
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aesfile.__main__ import main


class CliTests(unittest.TestCase):

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)

        self.root = Path(self.tempdir.name)
        self.source = self.root / "hello.txt"

        self.source.write_bytes(b"Hello, CLI!")

    def test_encrypt_then_decrypt_with_custom_output(self):
        encrypted = self.root / "encrypted.data"
        restored = self.root / "restored.txt"

        with patch(
            "aesfile.__main__.getpass.getpass",
            side_effect=[
                "strong test passphrase",
                "strong test passphrase"
            ]
        ):
            self.assertEqual(
                main([
                    "encrypt",
                    str(self.source),
                    "-o",
                    str(encrypted)
                ]),
                0
            )

        with patch(
            "aesfile.__main__.getpass.getpass",
            return_value="strong test passphrase"
        ):
            self.assertEqual(
                main([
                    "decrypt",
                    str(encrypted),
                    "-o",
                    str(restored)
                ]),
                0
            )

        self.assertEqual(
            restored.read_bytes(),
            self.source.read_bytes()
        )

    def test_mismatched_confirmation_creates_no_output(self):
        encrypted = self.root / "hello.txt.aes"

        with patch(
            "aesfile.__main__.getpass.getpass",
            side_effect=[
                "passphrase a",
                "passphrase b"
            ]
        ):
            self.assertEqual(
                main(["encrypt", str(self.source)]),
                1
            )

        self.assertFalse(encrypted.exists())

    def test_encrypted_file_is_not_overwritten(self):
        encrypted = self.root / "hello.txt.aes"
        encrypted.write_bytes(b"already here")

        with patch(
            "aesfile.__main__.getpass.getpass",
            side_effect=[
                "some passphrase",
                "some passphrase"
            ]
        ):
            self.assertEqual(
                main(["encrypt", str(self.source)]),
                1
            )

        self.assertEqual(
            encrypted.read_bytes(),
            b"already here"
        )


if __name__ == "__main__":
    unittest.main()
