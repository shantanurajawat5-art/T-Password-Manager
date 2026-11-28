# Ternovate Cyber Security Internship — Minor Project
## Encrypted Command-Line Password Manager

**Internship ID:** TT-INT-2026-10/2639  
**Project type:** Minor project  
**Language:** Python

### Overview
This educational command-line application stores website/service credentials in a local JSON vault. Password values are encrypted using AES-256-GCM. A 256-bit encryption key is derived from the user's master password using PBKDF2-HMAC-SHA256 with a random per-vault salt and 600,000 iterations.

### Features
- Create and unlock a local encrypted vault
- Add, retrieve, list and delete credential records
- Generate random passwords using Python's `secrets` module
- AES-GCM authenticated encryption with a fresh nonce per encryption
- Master-password verification without storing the master password
- Atomic vault-file writes and basic file permission restriction where supported
- Unit tests for encryption, unlocking, CRUD operations and password generation

### Requirements
- Python 3.10 or newer
- `cryptography` library

### Setup (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

### Run
```powershell
py src/password_manager.py
```
On first run, create a unique master password of at least 12 characters. The program creates `vault.json` in the current working directory.

### Run tests
```powershell
py -m unittest discover -s tests -v
```

### Important safety notes
- Use dummy/test credentials while learning and taking screenshots. Do not use this educational project as your only password manager for real accounts.
- Keep `vault.json` private. Never commit it to GitHub.
- Never commit your master password or real credentials.
- If you forget the master password, the vault cannot be recovered.
- This is a learning project, not a professionally audited password manager.

### Project structure
```text
Ternovate_Password_Manager_Project/
├── src/
│   └── password_manager.py
├── tests/
│   └── test_password_manager.py
├── docs/
│   ├── Project_Report.md
│   └── GitHub_Submission_Guide.md
├── .gitignore
├── requirements.txt
└── README.md
```

### Author
Prepared as an educational internship project for Ternovate Technology.
