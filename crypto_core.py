"""
crypto_core.py - all the cryptography for the AES File Encryption Locker.

What is in here:
  * derive_key()          : turns a password into a 256-bit AES key (PBKDF2)
  * lock_file()           : encrypts any file with AES-256 (GCM mode)
  * unlock_file()         : decrypts a .locked file with the same password
  * encrypt_image_ecb_cbc : encrypts an image's pixels with ECB and with CBC
                            so the two modes can be compared visually

Library used: PyCryptodome (pip install pycryptodome)
"""

import os

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
MAGIC = b"AESLOCK1"         # 8 bytes written at the start of every locked file
SALT_SIZE = 16              # random salt for PBKDF2 (makes every key unique)
NONCE_SIZE = 12             # random nonce for AES-GCM (recommended size)
TAG_SIZE = 16               # GCM authentication tag (detects wrong password / tampering)
KEY_SIZE = 32               # 32 bytes = 256 bits  ->  AES-256
PBKDF2_ITERATIONS = 200_000 # slows down password-guessing attacks
LOCKED_EXT = ".locked"


class WrongPasswordError(Exception):
    """Raised when the password is wrong or the locked file was modified."""


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------
def derive_key(password: str, salt: bytes) -> bytes:
    """Stretch a human password into a 256-bit AES key using PBKDF2-HMAC-SHA256."""
    return PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=KEY_SIZE,
        count=PBKDF2_ITERATIONS,
        hmac_hash_module=SHA256,
    )


# ---------------------------------------------------------------------------
# Lock / unlock in memory (bytes in, bytes out)
# ---------------------------------------------------------------------------
def encrypt_bytes(data: bytes, password: str, original_name: str = "") -> bytes:
    """
    Encrypt data with AES-256-GCM.

    Locked file layout:
        MAGIC(8) | SALT(16) | NONCE(12) | TAG(16) | CIPHERTEXT
    The ciphertext contains: name_length(2 bytes) | original file name | file data
    so the original file name is hidden too.
    """
    salt = get_random_bytes(SALT_SIZE)
    nonce = get_random_bytes(NONCE_SIZE)
    key = derive_key(password, salt)

    name_bytes = original_name.encode("utf-8")
    plaintext = len(name_bytes).to_bytes(2, "big") + name_bytes + data

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(MAGIC)  # header is authenticated (but not encrypted)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return MAGIC + salt + nonce + tag + ciphertext


def decrypt_bytes(blob: bytes, password: str):
    """Reverse of encrypt_bytes(). Returns (original_name, data)."""
    header_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE + TAG_SIZE
    if len(blob) < header_len or not blob.startswith(MAGIC):
        raise ValueError("This is not a file locked by AES File Locker.")

    pos = len(MAGIC)
    salt = blob[pos:pos + SALT_SIZE];   pos += SALT_SIZE
    nonce = blob[pos:pos + NONCE_SIZE]; pos += NONCE_SIZE
    tag = blob[pos:pos + TAG_SIZE];     pos += TAG_SIZE
    ciphertext = blob[pos:]

    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(MAGIC)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        # GCM tag did not match -> wrong password or file was changed
        raise WrongPasswordError("Wrong password, or the locked file has been tampered with.")

    name_len = int.from_bytes(plaintext[:2], "big")
    original_name = plaintext[2:2 + name_len].decode("utf-8")
    data = plaintext[2 + name_len:]
    return original_name, data


# ---------------------------------------------------------------------------
# Lock / unlock files on disk
# ---------------------------------------------------------------------------
def lock_file(path: str, password: str, delete_original: bool = False) -> str:
    """Encrypt the file at `path`. Writes `<path>.locked` and returns its path."""
    if not password:
        raise ValueError("Password cannot be empty.")
    with open(path, "rb") as f:
        data = f.read()

    blob = encrypt_bytes(data, password, os.path.basename(path))
    out_path = path + LOCKED_EXT
    with open(out_path, "wb") as f:
        f.write(blob)

    if delete_original:
        os.remove(path)
    return out_path


def unlock_file(locked_path: str, password: str, out_dir: str = None) -> str:
    """Decrypt a .locked file. Restores the original file and returns its path."""
    with open(locked_path, "rb") as f:
        blob = f.read()

    original_name, data = decrypt_bytes(blob, password)

    out_dir = out_dir or os.path.dirname(os.path.abspath(locked_path))
    out_path = os.path.join(out_dir, original_name)
    # never overwrite an existing file: add "_unlocked" before the extension
    if os.path.exists(out_path):
        stem, ext = os.path.splitext(original_name)
        out_path = os.path.join(out_dir, f"{stem}_unlocked{ext}")

    with open(out_path, "wb") as f:
        f.write(data)
    return out_path


# ---------------------------------------------------------------------------
# ECB vs CBC image comparison
# ---------------------------------------------------------------------------
def encrypt_image_ecb_cbc(image, key: bytes = None):
    """
    Encrypt the raw pixels of a PIL image with AES-ECB and AES-CBC.

    The encrypted bytes are put back into an image of the same size so we can
    *see* the ciphertext:
      * ECB encrypts identical 16-byte blocks to identical output, so the
        outline of the picture is still visible  -> ECB leaks patterns.
      * CBC chains every block with the previous one (plus a random IV),
        so the output looks like random noise    -> CBC hides patterns.

    Returns (ecb_image, cbc_image).
    """
    from PIL import Image  # imported here so the core works without Pillow

    key = key or get_random_bytes(KEY_SIZE)
    img = image.convert("RGB")
    raw = img.tobytes()
    padded = pad(raw, AES.block_size)

    ecb_bytes = AES.new(key, AES.MODE_ECB).encrypt(padded)
    cbc_bytes = AES.new(key, AES.MODE_CBC, iv=get_random_bytes(16)).encrypt(padded)

    # drop the padding bytes so the data fits the original width x height
    ecb_img = Image.frombytes("RGB", img.size, ecb_bytes[:len(raw)])
    cbc_img = Image.frombytes("RGB", img.size, cbc_bytes[:len(raw)])
    return ecb_img, cbc_img
