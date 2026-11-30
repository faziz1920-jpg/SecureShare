
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from security import crypto


class TestCrypto(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        key_patch = patch.object(
            crypto,
            "KEY_PATH",
            Path(self.tmp.name) / "aes.key"
        )

        key_patch.start()
        self.addCleanup(key_patch.stop)

        self.data = b"SecureShare - Test cryptographique"

    def test_01_aes_key(self):
        key = crypto.get_aes_key()
        self.assertEqual(len(key), 32)

    def test_02_nonce_length(self):
        _, nonce = crypto.encrypt_file(self.data)
        self.assertEqual(len(nonce), 12)

    def test_03_encryption(self):
        encrypted, _ = crypto.encrypt_file(self.data)
        self.assertNotEqual(encrypted, self.data)

    def test_04_decryption(self):
        encrypted, nonce = crypto.encrypt_file(self.data)
        decrypted = crypto.decrypt_file(encrypted, nonce)
        self.assertEqual(decrypted, self.data)

    def test_05_distinct_nonces(self):
        _, nonce1 = crypto.encrypt_file(self.data)
        _, nonce2 = crypto.encrypt_file(self.data)
        self.assertNotEqual(nonce1, nonce2)

    def test_06_sha256(self):
        expected = (
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad"
        )
        self.assertEqual(
            crypto.calculate_sha256(b"abc"),
            expected
        )

    def test_07_tampered_file(self):
        encrypted, nonce = crypto.encrypt_file(self.data)

        modified = (
            bytes([encrypted[0] ^ 1]) + encrypted[1:]
        )

        with self.assertRaises(InvalidTag):
            crypto.decrypt_file(modified, nonce)


if __name__ == "__main__":
    unittest.main()
