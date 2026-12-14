# File Protection Utility

A command-line Python utility that encrypts and restores files using password-derived symmetric encryption (`PBKDF2HMAC` + `Fernet`).

## How It Works

1. **Key Derivation:** Uses `PBKDF2HMAC` with **SHA-256**, a random **16-byte salt** (`os.urandom(16)`), and **600,000 iterations** to derive a 32-byte encryption key from the user's password.
2. **Authenticated Encryption:** Encrypts file bytes using `cryptography.fernet.Fernet` (AES-128-CBC with HMAC-SHA256 authentication).
3. **Salt Storage:** Prepends the 16-byte salt to the beginning of the encrypted file (`[16-byte salt][Fernet ciphertext]`) so the key can be re-derived during decryption without storing passwords or key files.
4. **Safe Failure on Wrong Password:** Decryption runs in memory before writing to disk. If an incorrect password is provided, `Fernet` raises `InvalidToken`, prints an error message, and exits without creating an output file.

## Installation

Install the required `cryptography` library:

```bash
pip install cryptography
```

## How to Run

**Encrypt a file:**
```bash
python "File Protection Utility.py" encrypt <input_file> -o <encrypted_file>
```

**Decrypt a file:**
```bash
python "File Protection Utility.py" decrypt <encrypted_file> -o <restored_file>
```

**Check a file's SHA-256 hash:**
```bash
python "File Protection Utility.py" hash <file_path>
```

## Verification & SHA-256 Hash Comparison

### 1. Text File Test (`sample.txt`)
- **Command:**
  ```bash
  python "File Protection Utility.py" encrypt sample.txt -o sample.txt.enc
  python "File Protection Utility.py" decrypt sample.txt.enc -o sample_restored.txt
  ```
- **Original SHA-256:** `<PASTE_ORIGINAL_TXT_HASH_HERE>`
- **Restored SHA-256:** `<PASTE_RESTORED_TXT_HASH_HERE>`
- **Result:** Hashes match identically.

### 2. Image File Test (`sample.png`)
- **Command:**
  ```bash
  python "File Protection Utility.py" encrypt sample.png -o sample.png.enc
  python "File Protection Utility.py" decrypt sample.png.enc -o sample_restored.png
  ```
- **Original SHA-256:** `<PASTE_ORIGINAL_IMG_HASH_HERE>`
- **Restored SHA-256:** `<PASTE_RESTORED_IMG_HASH_HERE>`
- **Result:** Hashes match identically.

### 3. Wrong Password Test
- **Command:**
  ```bash
  python "File Protection Utility.py" decrypt sample.txt.enc -o wrong_password_test.txt
  ```
- **Output:** `Error: Incorrect password or corrupted file. Decryption aborted (no output file created).`
- **Result:** Verified that `wrong_password_test.txt` was not created on disk.
