
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from security import signature


class TestSignature(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)

        root = Path(cls.tmp.name)

        key_patch = patch.multiple(
            signature,
            KEY_DIR=root,
            PRIVATE_KEY_PATH=root / "private_key.pem",
            PUBLIC_KEY_PATH=root / "public_key.pem"
        )

        key_patch.start()
        cls.addClassCleanup(key_patch.stop)

        signature.generate_keys()

        cls.data = b"SecureShare - Test signature numerique"

    def test_01_key_generation(self):
        self.assertTrue(signature.PRIVATE_KEY_PATH.exists())
        self.assertTrue(signature.PUBLIC_KEY_PATH.exists())

    def test_02_rsa_key_size(self):
        public_key = serialization.load_pem_public_key(
            signature.PUBLIC_KEY_PATH.read_bytes()
        )

        self.assertEqual(public_key.key_size, 3072)

    def test_03_signature(self):
        signed = signature.sign_data(self.data)
        self.assertEqual(len(signed), 384)

    def test_04_signature_verification(self):
        signed = signature.sign_data(self.data)

        self.assertTrue(
            signature.verify_signature(self.data, signed)
        )

    def test_05_modified_document(self):
        signed = signature.sign_data(self.data)

        self.assertFalse(
            signature.verify_signature(
                self.data + b"modified",
                signed
            )
        )

    def test_06_modified_signature(self):
        signed = signature.sign_data(self.data)

        modified = (
            bytes([signed[0] ^ 1]) + signed[1:]
        )

        self.assertFalse(
            signature.verify_signature(self.data, modified)
        )

    def test_07_key_preservation(self):
        old_private = signature.PRIVATE_KEY_PATH.read_bytes()
        old_public = signature.PUBLIC_KEY_PATH.read_bytes()

        signature.generate_keys()

        self.assertEqual(
            signature.PRIVATE_KEY_PATH.read_bytes(),
            old_private
        )

        self.assertEqual(
            signature.PUBLIC_KEY_PATH.read_bytes(),
            old_public
        )


from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pki import certificate_validation as validation


class TestCertificate(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)

        root = Path(cls.tmp.name)

        key_patch = patch.multiple(
            signature,
            KEY_DIR=root,
            PRIVATE_KEY_PATH=root / "private_key.pem",
            PUBLIC_KEY_PATH=root / "public_key.pem"
        )

        key_patch.start()
        cls.addClassCleanup(key_patch.stop)

        signature.generate_keys()

        cls.public_key = serialization.load_pem_public_key(
            signature.PUBLIC_KEY_PATH.read_bytes()
        )

        ca_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        )

        ca_name = x509.Name([
            x509.NameAttribute(
                NameOID.COMMON_NAME, "SecureShare Test CA"
            )
        ])

        cert_name = x509.Name([
            x509.NameAttribute(
                NameOID.COMMON_NAME, "SecureShare Test"
            )
        ])

        now = datetime.now(timezone.utc)

        def key_usage(is_ca):
            return x509.KeyUsage(
                digital_signature=not is_ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=is_ca,
                crl_sign=is_ca,
                encipher_only=False,
                decipher_only=False
            )

        cls.ca = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True
            )
            .add_extension(key_usage(True), critical=True)
            .sign(ca_key, hashes.SHA256())
        )

        cls.cert = (
            x509.CertificateBuilder()
            .subject_name(cert_name)
            .issuer_name(ca_name)
            .public_key(cls.public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True
            )
            .add_extension(key_usage(False), critical=True)
            .sign(ca_key, hashes.SHA256())
        )

        ca_path = root / "ca_certificate.pem"

        ca_path.write_bytes(
            cls.ca.public_bytes(serialization.Encoding.PEM)
        )

        ca_patch = patch.object(
            validation, "CA_CERT_PATH", ca_path
        )

        ca_patch.start()
        cls.addClassCleanup(ca_patch.stop)

    def test_01_local_ca(self):
        self.assertEqual(self.ca.subject, self.ca.issuer)

    def test_02_valid_certificate(self):
        self.assertTrue(
            validation.verify_local_certificate(self.cert)
        )

    def test_03_public_key_match(self):
        self.assertEqual(
            self.cert.public_key().public_numbers(),
            self.public_key.public_numbers()
        )

    def test_04_expired_certificate(self):
        with patch.object(validation, "datetime") as clock:
            clock.now.return_value = (
                self.cert.not_valid_after_utc
                + timedelta(seconds=1)
            )

            with self.assertRaises(ValueError):
                validation.verify_local_certificate(self.cert)

    def test_05_not_yet_valid_certificate(self):
        with patch.object(validation, "datetime") as clock:
            clock.now.return_value = (
                self.cert.not_valid_before_utc
                - timedelta(seconds=1)
            )

            with self.assertRaises(ValueError):
                validation.verify_local_certificate(self.cert)

    def test_06_tampered_certificate(self):
        der = self.cert.public_bytes(
            serialization.Encoding.DER
        )

        modified = der[:-1] + bytes([der[-1] ^ 1])

        modified_cert = x509.load_der_x509_certificate(
            modified
        )

        with self.assertRaises(InvalidSignature):
            validation.verify_local_certificate(modified_cert)


if __name__ == "__main__":
    unittest.main()
