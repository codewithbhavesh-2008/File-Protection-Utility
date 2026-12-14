import argparse
import base64
import getpass
import hashlib
import os
import sys

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600_000


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a URL-safe base64-encoded 32-byte key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def calculate_sha256(filepath: str) -> str:
    """Return the SHA-256 hex digest of a file."""
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Encrypt a file and store the 16-byte salt at the start of the output."""
    if not os.path.isfile(input_path):
        print(f"Error: Input file '{input_path}' not found.", file=sys.stderr)
        sys.exit(1)

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    fernet = Fernet(key)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = fernet.encrypt(plaintext)

    with open(output_path, "wb") as f:
        f.write(salt + ciphertext)

    print(f"Encrypted '{input_path}' -> '{output_path}'")
    print(f"Original SHA-256: {calculate_sha256(input_path)}")


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Extract the salt, derive the key, and decrypt only if the password is valid."""
    if not os.path.isfile(input_path):
        print(f"Error: Encrypted file '{input_path}' not found.", file=sys.stderr)
        sys.exit(1)

    with open(input_path, "rb") as f:
        file_data = f.read()

    if len(file_data) <= SALT_SIZE:
        print("Error: File is too short or corrupted.", file=sys.stderr)
        sys.exit(1)

    salt = file_data[:SALT_SIZE]
    ciphertext = file_data[SALT_SIZE:]

    key = derive_key(password, salt)
    fernet = Fernet(key)

    try:
        plaintext = fernet.decrypt(ciphertext)
    except InvalidToken:
        print(
            "Error: Incorrect password or corrupted file. Decryption aborted (no output file created).",
            file=sys.stderr,
        )
        sys.exit(1)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted '{input_path}' -> '{output_path}'")
    print(f"Restored SHA-256: {calculate_sha256(output_path)}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Password-based File Protection Utility using PBKDF2HMAC and Fernet."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    enc_parser = subparsers.add_parser("encrypt", help="Encrypt a file")
    enc_parser.add_argument("input_file", help="Path to the file to encrypt")
    enc_parser.add_argument(
        "-o", "--output", help="Output file path (default: <input_file>.enc)"
    )

    dec_parser = subparsers.add_parser("decrypt", help="Decrypt a file")
    dec_parser.add_argument("input_file", help="Path to the encrypted file")
    dec_parser.add_argument(
        "-o", "--output", required=True, help="Output path for the restored file"
    )

    hash_parser = subparsers.add_parser("hash", help="Print SHA-256 hash of a file")
    hash_parser.add_argument("input_file", help="Path to the file")

    args = parser.parse_args()

    if args.command == "hash":
        if not os.path.isfile(args.input_file):
            print(f"Error: File '{args.input_file}' not found.", file=sys.stderr)
            sys.exit(1)
        print(f"SHA-256 ({args.input_file}): {calculate_sha256(args.input_file)}")
        return

    password = getpass.getpass("Enter password: ")
    if not password:
        print("Error: Password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    if args.command == "encrypt":
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.", file=sys.stderr)
            sys.exit(1)
        output_path = args.output or f"{args.input_file}.enc"
        encrypt_file(args.input_file, output_path, password)

    elif args.command == "decrypt":
        decrypt_file(args.input_file, args.output, password)


if __name__ == "__main__":
    main()
