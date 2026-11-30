
import os
import tempfile
import unittest
from pathlib import Path

from aesfile.crypto import (
    AuthenticationError,
    FileCryptoError,
    HEADER_SIZE,
    MAX_PLAINTEXT_SIZE,
    decrypt_file,
    encrypt_file,
)


class FileEncryptionTests(unittest.TestCase):

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)

        self.root = Path(self.tempdir.name)
        self.source = self.root / "sample.bin"
        self.encrypted = self.root / "sample.bin.aes"
        self.recovered = self.root / "recovered.bin"

        self.password = "correct horse battery staple 🐴"

    def round_trip(self, data):
        self.source.write_bytes(data)

        encrypt_file(
            self.source,
            self.encrypted,
            self.password
        )

        self.assertNotEqual(
            self.encrypted.read_bytes(),
            data
        )

        decrypt_file(
            self.encrypted,
            self.recovered,
            self.password
        )

        self.assertEqual(
            self.recovered.read_bytes(),
            data
        )

        self.assertEqual(
            self.source.read_bytes(),
            data
        )

    def test_text(self):
        self.round_trip(
            b"Hello from AES File Encryption Utility!\n"
        )

    def test_binary(self):
        self.round_trip(bytes(range(256)) * 100)

    def test_empty_file(self):
        self.round_trip(b"")

    def test_incorrect_password_rejected_without_output(self):
        self.source.write_bytes(b"classified lab notes")

        encrypt_file(
            self.source,
            self.encrypted,
            self.password
        )

        with self.assertRaises(AuthenticationError):
            decrypt_file(
                self.encrypted,
                self.recovered,
                "wrong password"
            )

        self.assertFalse(self.recovered.exists())

    def test_modified_ciphertext_rejected_without_output(self):
        self.source.write_bytes(b"confidential data")

        encrypt_file(
            self.source,
            self.encrypted,
            self.password
        )

        encrypted = bytearray(self.encrypted.read_bytes())
        encrypted[HEADER_SIZE] ^= 1

        self.encrypted.write_bytes(encrypted)

        with self.assertRaises(AuthenticationError):
            decrypt_file(
                self.encrypted,
                self.recovered,
                self.password
            )

        self.assertFalse(self.recovered.exists())

    def test_modified_header_rejected(self):
        self.source.write_bytes(b"confidential data")

        encrypt_file(
            self.source,
            self.encrypted,
            self.password
        )

        encrypted = bytearray(self.encrypted.read_bytes())
        encrypted[8] ^= 1

        self.encrypted.write_bytes(encrypted)

        with self.assertRaises(AuthenticationError):
            decrypt_file(
                self.encrypted,
                self.recovered,
                self.password
            )

        self.assertFalse(self.recovered.exists())

    def test_truncated_file_rejected(self):
        self.encrypted.write_bytes(b"AESFILE1")

        with self.assertRaises(FileCryptoError):
            decrypt_file(
                self.encrypted,
                self.recovered,
                self.password
            )

    def test_does_not_overwrite_existing_destination(self):
        self.source.write_bytes(b"original")
        self.encrypted.write_bytes(b"DO NOT OVERWRITE")

        with self.assertRaises(FileExistsError):
            encrypt_file(
                self.source,
                self.encrypted,
                self.password
            )

        self.assertEqual(
            self.encrypted.read_bytes(),
            b"DO NOT OVERWRITE"
        )

    def test_does_not_overwrite_decrypted_destination(self):
        self.source.write_bytes(b"original")

        encrypt_file(
            self.source,
            self.encrypted,
            self.password
        )

        self.recovered.write_bytes(b"DO NOT OVERWRITE")

        with self.assertRaises(FileExistsError):
            decrypt_file(
                self.encrypted,
                self.recovered,
                self.password
            )

        self.assertEqual(
            self.recovered.read_bytes(),
            b"DO NOT OVERWRITE"
        )

    def test_each_encryption_has_fresh_salt_and_nonce(self):
        self.source.write_bytes(b"repeat")

        encrypt_file(
            self.source,
            self.encrypted,
            self.password
        )

        second = self.root / "second.aes"

        encrypt_file(
            self.source,
            second,
            self.password
        )

        self.assertNotEqual(
            self.encrypted.read_bytes(),
            second.read_bytes()
        )

    def test_refuses_in_place_encryption(self):
        self.source.write_bytes(b"keep this")

        with self.assertRaises(FileCryptoError):
            encrypt_file(
                self.source,
                self.source,
                self.password
            )

        self.assertEqual(
            self.source.read_bytes(),
            b"keep this"
        )

    def test_rejects_files_over_limit(self):
        with self.source.open("wb") as handle:
            handle.truncate(MAX_PLAINTEXT_SIZE + 1)

        with self.assertRaises(FileCryptoError):
            encrypt_file(
                self.source,
                self.encrypted,
                self.password
            )

        self.assertFalse(self.encrypted.exists())


if __name__ == "__main__":
    unittest.main()
