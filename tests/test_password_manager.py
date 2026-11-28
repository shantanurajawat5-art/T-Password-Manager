import tempfile
import unittest
from pathlib import Path

from src.password_manager import (
    add_entry, create_vault, delete_entry, decrypt, derive_key,
    encrypt, generate_password, get_entry, load_vault, unlock_vault,
    VaultError,
)


class PasswordManagerTests(unittest.TestCase):
    def test_encrypt_decrypt_round_trip(self):
        key = derive_key("a sufficiently long test master password", b"0123456789abcdef")
        blob = encrypt(key, "dummy-password-123!")
        self.assertEqual(decrypt(key, blob), "dummy-password-123!")

    def test_wrong_key_cannot_decrypt(self):
        key1 = derive_key("first test master password", b"0123456789abcdef")
        key2 = derive_key("second test master password", b"0123456789abcdef")
        blob = encrypt(key1, "test")
        with self.assertRaises(VaultError):
            decrypt(key2, blob)

    def test_vault_create_and_unlock(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "vault.json"
            create_vault("unique test master password", path)
            self.assertEqual(len(unlock_vault("unique test master password", path)), 32)
            with self.assertRaises(VaultError):
                unlock_vault("incorrect test password", path)

    def test_add_get_delete_entry(self):
        key = derive_key("test master password", b"0123456789abcdef")
        vault = {"entries": {}}
        add_entry(vault, key, "Example.com", "student", "dummy-password")
        result = get_entry(vault, key, "example.com")
        self.assertEqual(result, {"username": "student", "password": "dummy-password"})
        self.assertTrue(delete_entry(vault, "EXAMPLE.COM"))
        self.assertIsNone(get_entry(vault, key, "example.com"))

    def test_generator_requirements(self):
        password = generate_password(24)
        self.assertEqual(len(password), 24)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in password))

    def test_reject_short_master_password(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                create_vault("short", Path(folder) / "vault.json")


if __name__ == "__main__":
    unittest.main()
