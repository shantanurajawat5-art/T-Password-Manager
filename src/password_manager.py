"""Educational encrypted command-line password manager.

Uses AES-256-GCM for authenticated encryption and PBKDF2-HMAC-SHA256
for deriving a vault key from a master password.
"""
from __future__ import annotations

import base64
import getpass
import json
import os
import secrets
import string
import tempfile
from pathlib import Path
from typing import Any

VAULT_FILE = Path("vault.json")
PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
NONCE_BYTES = 12
MIN_MASTER_LENGTH = 12
SPECIALS = "!@#$%^&*()-_=+"

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class VaultError(Exception):
    """Raised when a vault cannot safely be read or unlocked."""


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise VaultError("Vault contains invalid encoded data.") from exc


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from the master password and random salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(master_password.encode("utf-8"))


def encrypt(key: bytes, plaintext: str) -> dict[str, str]:
    """Encrypt text with AES-GCM and a fresh random 96-bit nonce."""
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return {"nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}


def decrypt(key: bytes, blob: dict[str, str]) -> str:
    """Decrypt and authenticate an AES-GCM record."""
    try:
        nonce = _b64d(blob["nonce"])
        ciphertext = _b64d(blob["ciphertext"])
        if len(nonce) != NONCE_BYTES:
            raise VaultError("Invalid nonce length in vault.")
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")
    except (KeyError, TypeError, UnicodeDecodeError, InvalidTag) as exc:
        raise VaultError("Could not decrypt data: wrong key or modified vault.") from exc


def save_vault(vault: dict[str, Any], path: Path = VAULT_FILE) -> None:
    """Write vault atomically to reduce the chance of a partially written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(vault, indent=2).encode("utf-8")
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
        # Restrict permissions on platforms that support POSIX modes.
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def load_vault(path: Path = VAULT_FILE) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            vault = json.load(handle)
        if not isinstance(vault, dict) or not {"salt", "verify", "entries"} <= vault.keys():
            raise VaultError("Vault structure is invalid.")
        if not isinstance(vault["entries"], dict):
            raise VaultError("Vault entries are invalid.")
        return vault
    except FileNotFoundError:
        raise
    except (json.JSONDecodeError, OSError) as exc:
        raise VaultError("Vault file is unreadable or corrupted.") from exc


def create_vault(master_password: str, path: Path = VAULT_FILE) -> None:
    if len(master_password) < MIN_MASTER_LENGTH:
        raise ValueError(f"Master password must be at least {MIN_MASTER_LENGTH} characters.")
    salt = os.urandom(SALT_BYTES)
    key = derive_key(master_password, salt)
    vault = {
        "version": 1,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "cipher": "AES-256-GCM",
        "salt": _b64e(salt),
        "verify": encrypt(key, "vault-verified"),
        "entries": {},
    }
    save_vault(vault, path)


def unlock_vault(master_password: str, path: Path = VAULT_FILE) -> bytes:
    vault = load_vault(path)
    if vault.get("kdf") != "PBKDF2-HMAC-SHA256" or vault.get("cipher") != "AES-256-GCM":
        raise VaultError("Unsupported vault format or cryptographic settings.")
    if vault.get("iterations") != PBKDF2_ITERATIONS:
        raise VaultError("Unexpected key-derivation settings.")
    salt = _b64d(vault["salt"])
    if len(salt) != SALT_BYTES:
        raise VaultError("Invalid salt length in vault.")
    key = derive_key(master_password, salt)
    if decrypt(key, vault["verify"]) != "vault-verified":
        raise VaultError("Master password verification failed.")
    return key


def generate_password(length: int = 20) -> str:
    """Generate a password with lowercase, uppercase, digit and symbol."""
    if not isinstance(length, int) or length < 12 or length > 128:
        raise ValueError("Password length must be between 12 and 128.")
    alphabet = string.ascii_letters + string.digits + SPECIALS
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in candidate)
                and any(c.isupper() for c in candidate)
                and any(c.isdigit() for c in candidate)
                and any(c in SPECIALS for c in candidate)):
            return candidate


def add_entry(vault: dict[str, Any], key: bytes, site: str,
              username: str, password: str) -> None:
    site = site.strip().lower()
    if not site or not username.strip() or not password:
        raise ValueError("Site, username and password are required.")
    vault["entries"][site] = {
        "username": username.strip(),
        "password": encrypt(key, password),
    }


def get_entry(vault: dict[str, Any], key: bytes, site: str) -> dict[str, str] | None:
    entry = vault["entries"].get(site.strip().lower())
    if entry is None:
        return None
    return {
        "username": entry["username"],
        "password": decrypt(key, entry["password"]),
    }


def delete_entry(vault: dict[str, Any], site: str) -> bool:
    return vault["entries"].pop(site.strip().lower(), None) is not None


def run_cli() -> None:
    print("=== Ternovate Educational Password Manager ===")
    if not VAULT_FILE.exists():
        print("First-time setup: choose a strong, unique master password.")
        first = getpass.getpass("Create master password (12+ characters): ")
        confirm = getpass.getpass("Confirm master password: ")
        if first != confirm:
            print("Passwords do not match.")
            return
        try:
            create_vault(first)
        except ValueError as exc:
            print(exc)
            return
        print("Vault created. Keep the master password safe; it cannot be recovered.")

    try:
        master = getpass.getpass("Master password: ")
        key = unlock_vault(master)
        vault = load_vault()
    except (VaultError, FileNotFoundError) as exc:
        print(f"Unable to unlock vault: {exc}")
        return

    while True:
        print("""
--- MENU ---
1. Add credential
2. Retrieve credential
3. List saved sites
4. Delete credential
5. Generate password
6. Exit
""")
        choice = input("Choose an option: ").strip()
        try:
            if choice == "1":
                site = input("Website/service: ").strip()
                username = input("Username: ").strip()
                use_generated = input("Generate password? (y/n): ").strip().lower()
                password = generate_password() if use_generated == "y" else getpass.getpass("Password: ")
                add_entry(vault, key, site, username, password)
                save_vault(vault)
                print("Credential saved.")
            elif choice == "2":
                site = input("Website/service: ").strip()
                entry = get_entry(vault, key, site)
                if entry is None:
                    print("No credential found.")
                else:
                    print(f"Username: {entry['username']}")
                    print(f"Password: {entry['password']}")
            elif choice == "3":
                if not vault["entries"]:
                    print("Vault is empty.")
                else:
                    for site in sorted(vault["entries"]):
                        print(f"- {site}")
            elif choice == "4":
                site = input("Website/service to delete: ").strip()
                if delete_entry(vault, site):
                    save_vault(vault)
                    print("Credential deleted.")
                else:
                    print("No matching credential.")
            elif choice == "5":
                print("Generated password:", generate_password())
            elif choice == "6":
                print("Vault locked. Goodbye.")
                break
            else:
                print("Please choose a number from 1 to 6.")
        except (ValueError, VaultError, OSError) as exc:
            print(f"Operation failed: {exc}")


if __name__ == "__main__":
    run_cli()
