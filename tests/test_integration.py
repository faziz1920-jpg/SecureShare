
import io
import re
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database
from security import crypto, signature
from cryptography import x509
from cryptography.hazmat.primitives import serialization


class TestIntegration(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        root = Path(self.tmp.name)

        db_patch = patch.object(
            database, "DB_PATH", root / "test.db"
        )
        db_patch.start()
        self.addCleanup(db_patch.stop)

        import app as module

        database.init_db()

        self.app = module.app

        config_patch = patch.dict(self.app.config, {
            "TESTING": True,
            "SECRET_KEY": "temporary-integration-secret"
        })
        config_patch.start()
        self.addCleanup(config_patch.stop)

        original_storage = module.STORAGE_DIR

        self.storage = root / "storage"
        self.storage.mkdir()

        pki_dir = self.storage / "pki"
        pki_dir.mkdir()

        self.cert_path = (
            pki_dir / "secureshare_certificate.pem"
        )

        shutil.copy2(
            original_storage / "pki"
            / "secureshare_certificate.pem",
            self.cert_path
        )

        storage_patch = patch.object(
            module, "STORAGE_DIR", self.storage
        )
        storage_patch.start()
        self.addCleanup(storage_patch.stop)

        key_patch = patch.object(
            crypto, "KEY_PATH", root / "aes.key"
        )
        key_patch.start()
        self.addCleanup(key_patch.stop)

        self.assertTrue(signature.PRIVATE_KEY_PATH.exists())
        self.assertTrue(signature.PUBLIC_KEY_PATH.exists())

        self.alice = self.app.test_client()
        self.bob = self.app.test_client()

        self.connect(self.alice, "alice_test")
        self.connect(self.bob, "bob_test")

        self.content = b"SecureShare - Integration finale"

        response = self.alice.post("/upload", data={
            "csrf_token": self.token(self.alice, "/upload"),
            "file": (
                io.BytesIO(self.content),
                "secret_test.txt"
            )
        }, content_type="multipart/form-data")

        self.assertEqual(response.status_code, 302)

        with database.get_connection() as conn:
            self.file = conn.execute(
                "SELECT * FROM files"
            ).fetchone()

        self.assertIsNotNone(self.file)

        self.route = f"/download/{self.file['id']}"

        self.stored = (
            self.storage / self.file["stored_name"]
        )

    def token(self, client, page):
        response = client.get(page)
        self.assertEqual(response.status_code, 200)

        match = re.search(
            rb'name="csrf_token" value="([^"]+)"',
            response.data
        )

        self.assertIsNotNone(match)
        return match.group(1).decode()

    def connect(self, client, username):
        credentials = {
            "username": username,
            "password": "SecureTest2026!"
        }

        response = client.post("/register", data={
            **credentials,
            "csrf_token": self.token(client, "/register")
        })

        self.assertEqual(response.status_code, 302)

        response = client.post("/login", data={
            **credentials,
            "csrf_token": self.token(client, "/login")
        })

        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.location.endswith("/dashboard")
        )

    def test_01_authentication(self):
        self.assertEqual(
            self.alice.get("/dashboard").status_code, 200
        )
        self.assertEqual(
            self.bob.get("/dashboard").status_code, 200
        )

    def test_02_upload(self):
        self.assertTrue(self.stored.exists())

        self.assertIn(
            b"secret_test.txt",
            self.alice.get("/files").data
        )

    def test_03_encrypted_storage(self):
        self.assertNotEqual(
            self.stored.read_bytes(), self.content
        )

        self.assertEqual(len(self.file["nonce"]), 12)

        self.assertEqual(
            self.file["sha256"],
            crypto.calculate_sha256(self.content)
        )

        self.assertTrue(self.file["signature"])

    def test_04_download(self):
        response = self.alice.get(self.route)

        try:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, self.content)
        finally:
            response.close()

    def test_05_idor(self):
        self.assertNotIn(
            b"secret_test.txt",
            self.bob.get("/files").data
        )

        self.assertEqual(
            self.bob.get(self.route).status_code, 404
        )

    def test_06_unauthenticated_access(self):
        anonymous = self.app.test_client()

        for route in (
            "/dashboard", "/upload", "/files", self.route
        ):
            self.assertEqual(
                anonymous.get(route).status_code, 302
            )

    def test_07_missing_signature(self):
        with database.get_connection() as conn:
            conn.execute(
                "UPDATE files SET signature = ? WHERE id = ?",
                (b"", self.file["id"])
            )

        response = self.alice.get(self.route)

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            b"signature numerique absente",
            response.data
        )

    def test_08_tampered_encrypted_file(self):
        encrypted = self.stored.read_bytes()

        self.stored.write_bytes(
            bytes([encrypted[0] ^ 1]) + encrypted[1:]
        )

        self.assertEqual(
            self.alice.get(self.route).status_code, 400
        )

    def test_09_tampered_hash(self):
        wrong_hash = (
            "0" if self.file["sha256"][0] != "0" else "1"
        ) + self.file["sha256"][1:]

        with database.get_connection() as conn:
            conn.execute(
                "UPDATE files SET sha256 = ? WHERE id = ?",
                (wrong_hash, self.file["id"])
            )

        self.assertEqual(
            self.alice.get(self.route).status_code, 400
        )

    def test_10_tampered_signature(self):
        signed = self.file["signature"]

        modified = (
            bytes([signed[0] ^ 1]) + signed[1:]
        )

        with database.get_connection() as conn:
            conn.execute(
                "UPDATE files SET signature = ? WHERE id = ?",
                (modified, self.file["id"])
            )

        self.assertEqual(
            self.alice.get(self.route).status_code, 400
        )

    def test_11_tampered_certificate(self):
        cert = x509.load_pem_x509_certificate(
            self.cert_path.read_bytes()
        )

        der = cert.public_bytes(
            serialization.Encoding.DER
        )

        modified = der[:-1] + bytes([der[-1] ^ 1])

        modified_cert = x509.load_der_x509_certificate(
            modified
        )

        self.cert_path.write_bytes(
            modified_cert.public_bytes(
                serialization.Encoding.PEM
            )
        )

        self.assertEqual(
            self.alice.get(self.route).status_code, 400
        )

    def test_12_null_signature(self):
        try:
            with database.get_connection() as conn:
                conn.execute(
                    "UPDATE files SET signature = NULL WHERE id = ?",
                    (self.file["id"],)
                )
        except sqlite3.IntegrityError:
            # La base interdit deja une signature NULL.
            return

        self.assertEqual(
            self.alice.get(self.route).status_code, 400
        )


if __name__ == "__main__":
    unittest.main()
