"""Unit tests for crypto_core.py   -   run with:  python -m unittest discover tests"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import crypto_core as cc  # noqa: E402


class TestLocker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.src = os.path.join(self.tmp, "report.pdf")
        self.data = os.urandom(5000) + b"patient data"
        with open(self.src, "wb") as f:
            f.write(self.data)

    def test_key_is_256_bits(self):
        self.assertEqual(len(cc.derive_key("pw", b"0" * 16)), 32)

    def test_lock_then_unlock_restores_file(self):
        locked = cc.lock_file(self.src, "Secret#123", delete_original=True)
        self.assertTrue(locked.endswith(".locked"))
        self.assertFalse(os.path.exists(self.src))
        out = cc.unlock_file(locked, "Secret#123")
        self.assertEqual(os.path.basename(out), "report.pdf")
        with open(out, "rb") as f:
            self.assertEqual(f.read(), self.data)

    def test_locked_file_does_not_contain_plaintext(self):
        locked = cc.lock_file(self.src, "pw1234")
        with open(locked, "rb") as f:
            blob = f.read()
        self.assertNotIn(b"patient data", blob)
        self.assertNotIn(b"report.pdf", blob)

    def test_wrong_password_rejected(self):
        locked = cc.lock_file(self.src, "right-pw")
        with self.assertRaises(cc.WrongPasswordError):
            cc.unlock_file(locked, "wrong-pw")

    def test_tampering_detected(self):
        blob = bytearray(cc.encrypt_bytes(b"hello", "pw"))
        blob[-1] ^= 1
        with self.assertRaises(cc.WrongPasswordError):
            cc.decrypt_bytes(bytes(blob), "pw")

    def test_same_file_same_password_gives_different_output(self):
        self.assertNotEqual(cc.encrypt_bytes(b"x", "pw"), cc.encrypt_bytes(b"x", "pw"))

    def test_unlock_does_not_overwrite_existing_file(self):
        locked = cc.lock_file(self.src, "pw")
        out = cc.unlock_file(locked, "pw")
        self.assertEqual(os.path.basename(out), "report_unlocked.pdf")

    def test_ecb_leaks_patterns_cbc_does_not(self):
        from PIL import Image
        img = Image.new("RGB", (64, 64), (255, 255, 255))  # one flat colour
        ecb, cbc = cc.encrypt_image_ecb_cbc(img)
        ecb_bytes, cbc_bytes = ecb.tobytes(), cbc.tobytes()
        blocks = lambda b: [b[i:i + 16] for i in range(0, len(b) - 15, 16)]
        # ECB: a flat image gives only a few distinct ciphertext blocks
        self.assertLess(len(set(blocks(ecb_bytes))), 10)
        # CBC: every block is different
        self.assertEqual(len(set(blocks(cbc_bytes))), len(blocks(cbc_bytes)))


if __name__ == "__main__":
    unittest.main()
