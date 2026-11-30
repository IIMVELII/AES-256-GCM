
# AES File Encryption Utility

A Python command-line application that securely encrypts and decrypts
local files using AES-256-GCM encryption and password-based key derivation.

## Features

- Encrypt and decrypt local files using AES-256-GCM.
- Derive 256-bit encryption keys from passwords using scrypt.
- Generate a random salt and nonce for each encryption.
- Detect incorrect passwords and modified encrypted files.
- Protect existing files from accidental overwriting.
- Collect passwords securely using getpass.
- Support text files, PDFs, images, and other binary files.
- Provide automated unit tests.
- Support files up to 64 MiB.

## Technologies Used

- Python 3.10+
- cryptography
- AES-256-GCM
- Scrypt
- argparse
- getpass
- unittest

## Project Structure

```text
aes-file-encryption-utility/
├── aesfile/
│   ├── __init__.py
│   ├── __main__.py
│   └── crypto.py
├── tests/
│   ├── test_crypto.py
│   └── test_cli.py
├── requirements.txt
├── demo.txt
├── .gitignore
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/aes-file-encryption-utility.git
cd aes-file-encryption-utility
```

Replace YOUR_USERNAME with your actual GitHub username.

### 2. Create a virtual environment

For macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

For Windows:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Usage

### Encrypt a file

```bash
python -m aesfile encrypt demo.txt
```

Enter and confirm a password when prompted.

The program creates:

```text
demo.txt.aes
```

The original file is preserved.

### Decrypt a file

```bash
python -m aesfile decrypt demo.txt.aes -o recovered.txt
```

Enter the original password.

The program creates:

```text
recovered.txt
```

### Specify an output filename

Encrypt:

```bash
python -m aesfile encrypt demo.txt -o encrypted.aes
```

Decrypt:

```bash
python -m aesfile decrypt encrypted.aes -o restored.txt
```

### Display available commands

```bash
python -m aesfile --help
```

### Display the application version

```bash
python -m aesfile --version
```

## How Encryption Works

1. Read the original file as binary data.
2. Generate a random 16-byte salt.
3. Generate a random 12-byte nonce.
4. Derive a 256-bit key using scrypt.
5. Encrypt the data using AES-256-GCM.
6. Authenticate the file header as additional authenticated data.
7. Store the header, ciphertext, and authentication tag.

### Encrypted File Format

| Component | Size |
|---|---|
| Magic marker | 8 bytes |
| Salt | 16 bytes |
| Nonce | 12 bytes |
| Ciphertext | Variable |
| Authentication tag | 16 bytes |

The magic marker is AESFILE1.

## How Decryption Works

1. Read the encrypted file.
2. Validate the file format.
3. Extract the stored salt and nonce.
4. Derive the AES key from the entered password.
5. Authenticate and decrypt using AES-GCM.
6. Reject incorrect passwords or modified encrypted data.
7. Save the recovered plaintext to a new file.

## Security Features

### AES-256-GCM

Provides authenticated encryption to protect file
confidentiality and detect unauthorized modifications.

### Scrypt Key Derivation

Derives encryption keys from passwords using a
memory-hard password-based key derivation function.

Parameters:

- N = 32768
- r = 8
- p = 1
- Key length = 32 bytes

### Random Salt and Nonce

A fresh salt and nonce are generated for each file.

The salt prevents identical passwords from always producing
identical keys.

The nonce supports safe AES-GCM operation when used uniquely
with a given key.

### Authentication

AES-GCM verifies an authentication tag before returning
decrypted plaintext.

Incorrect passwords or modified encrypted data cause
authentication to fail.

### File Protection

- Original files are preserved.
- Existing output files are not overwritten.
- Decrypted plaintext is written only after authentication.

## Running Tests

Run all automated tests:

```bash
python -m unittest discover -s tests -v
```

The project includes 15 tests covering:

- Text encryption and decryption
- Binary data
- Empty files
- Incorrect passwords
- Ciphertext modifications
- Header modifications
- Truncated encrypted files
- File overwrite prevention
- Random salt and nonce generation
- File size limits
- Command-line behavior

## Security Limitations

- This is an educational and portfolio project.
- The implementation has not undergone an independent security audit.
- Files are limited to 64 MiB.
- The current implementation loads entire files into memory.
- Users must choose strong, unique passwords.
- Losing the password means losing access to the encrypted data.
- Original plaintext files are not automatically deleted.
- Encryption does not securely erase old copies or backups.
- File names and file sizes are not hidden.
- This utility is not a replacement for audited full-disk encryption.

## Future Improvements

- Authenticated streaming encryption for larger files.
- Progress indicators for encryption and decryption.
- Additional command-line options.
- Expanded testing.
- Automated testing with GitHub Actions.
- Versioned support for future encryption formats.

## License

No license has been selected yet.
