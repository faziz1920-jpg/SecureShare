
import re
import time
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database


class TestSecurity(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        db_patch = patch.object(
            database,
            "DB_PATH",
            Path(self.tmp.name) / "test.db"
        )

        db_patch.start()
        self.addCleanup(db_patch.stop)

        from app import app

        database.init_db()

        config_patch = patch.dict(app.config, {
            "TESTING": True,
            "SECRET_KEY": "temporary-test-secret"
        })

        config_patch.start()
        self.addCleanup(config_patch.stop)

        self.client = app.test_client()

        self.credentials = {
            "username": "security_test",
            "password": "SecureTest2026!"
        }

    def token(self, page):
        response = self.client.get(page)
        self.assertEqual(response.status_code, 200)

        match = re.search(
            rb'name="csrf_token" value="([^"]+)"',
            response.data
        )

        self.assertIsNotNone(match)
        return match.group(1).decode()

    def post_valid(self, route, data, page=None):
        return self.client.post(route, data={
            **data,
            "csrf_token": self.token(page or route)
        })

    def register(self):
        response = self.post_valid(
            "/register", self.credentials
        )
        self.assertEqual(response.status_code, 302)

    def login(self):
        response = self.post_valid(
            "/login", self.credentials
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.location.endswith("/dashboard")
        )

    def check_csrf(self, route, data, page=None):
        token = self.token(page or route)

        response = self.client.post(route, data=data)
        self.assertEqual(response.status_code, 400)

        response = self.client.post(route, data={
            **data,
            "csrf_token": "invalid"
        })
        self.assertEqual(response.status_code, 400)

        return self.client.post(route, data={
            **data,
            "csrf_token": token
        })

    def test_01_csrf_register(self):
        response = self.check_csrf(
            "/register", self.credentials
        )
        self.assertEqual(response.status_code, 302)

    def test_02_csrf_login(self):
        self.register()

        response = self.check_csrf(
            "/login", self.credentials
        )

        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.location.endswith("/dashboard")
        )

    def test_03_csrf_upload(self):
        self.register()
        self.login()

        response = self.check_csrf("/upload", {})

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            b"Veuillez choisir un fichier",
            response.data
        )

    def test_04_csrf_logout(self):
        self.register()
        self.login()

        response = self.check_csrf(
            "/logout", {}, "/dashboard"
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.client.get("/dashboard").status_code,
            302
        )

    def failed_login(self):
        response = self.post_valid("/login", {
            "username": self.credentials["username"],
            "password": "WrongPassword!"
        })

        self.assertEqual(response.status_code, 200)
        return response

    def test_05_brute_force_block(self):
        self.register()

        for _ in range(5):
            response = self.failed_login()

        self.assertIn(
            b"Trop de tentatives",
            response.data
        )

        response = self.post_valid(
            "/login", self.credentials
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            b"Compte temporairement bloque",
            response.data
        )

        self.assertEqual(
            self.client.get("/dashboard").status_code,
            302
        )

    def test_06_brute_force_expiration(self):
        self.register()

        for _ in range(5):
            self.failed_login()

        with database.get_connection() as conn:
            conn.execute("""
                UPDATE login_attempts
                SET blocked_until = ?
                WHERE username = ?
            """, (
                int(time.time()) - 1,
                self.credentials["username"]
            ))

        self.login()

    def test_07_attempts_reset(self):
        self.register()

        for _ in range(3):
            self.failed_login()

        self.login()

        with database.get_connection() as conn:
            attempt = conn.execute("""
                SELECT * FROM login_attempts
                WHERE username = ?
            """, (
                self.credentials["username"],
            )).fetchone()

        self.assertIsNone(attempt)

    def test_08_sqlite_connection_closed(self):
        with database.get_connection() as conn:
            conn.execute("SELECT 1")

        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")


if __name__ == "__main__":
    unittest.main()
