"""Security regression tests. Run: python -m unittest -v security_tests"""
import os
import tempfile
import unittest
from pathlib import Path

from encryption import encrypt_bytes, decrypt_bytes, encrypt_file, decrypt_file, EnvelopeError
from key_derivation import derive_wrap_key, period_id, ClockGuard, ClockDriftError, InvalidPeriod
from provisioning import generate_secret, save_secret, load_secret, encode_secret, decode_secret, confirm_devices

class SscETests(unittest.TestCase):
    def setUp(self): self.secret = bytes(range(32))

    def test_independent_instances_same_key(self):
        a=derive_wrap_key(self.secret,b"s"*32,b"f"*16,7)
        b=derive_wrap_key(bytes(self.secret),b"s"*32,b"f"*16,7)
        self.assertEqual(a,b)

    def test_period_keys_differ(self):
        self.assertNotEqual(derive_wrap_key(self.secret,b"s"*32,b"f"*16,7),derive_wrap_key(self.secret,b"s"*32,b"f"*16,8))

    def test_different_secrets_differ(self):
        self.assertNotEqual(derive_wrap_key(self.secret,b"s"*32,b"f"*16,7),derive_wrap_key(b"x"*32,b"s"*32,b"f"*16,7))

    def test_encrypt_decrypt(self):
        p=b"sample research file\x00"*20
        self.assertEqual(decrypt_bytes(encrypt_bytes(p,self.secret,12),self.secret),p)

    def test_modified_ciphertext_detected(self):
        e=bytearray(encrypt_bytes(b"secret",self.secret,12)); e[-1]^=1
        with self.assertRaises(EnvelopeError): decrypt_bytes(bytes(e),self.secret)

    def test_wrong_key_detected(self):
        with self.assertRaises(EnvelopeError): decrypt_bytes(encrypt_bytes(b"secret",self.secret,12),b"z"*32)

    def test_clock_drift(self):
        c=ClockGuard(2); c.check(100,50)
        with self.assertRaises(ClockDriftError): c.check(110,55)

    def test_invalid_period_identifiers(self):
        with self.assertRaises(InvalidPeriod): period_id(-1,60)
        with self.assertRaises(InvalidPeriod): period_id(10,7)

    def test_authentication_failure_never_writes_plaintext(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/"bad.ssce"; dst=Path(d)/"out.bin"
            data=bytearray(encrypt_bytes(b"hidden",self.secret,2)); data[-1]^=0x80; src.write_bytes(data)
            with self.assertRaises(EnvelopeError): decrypt_file(src,dst,self.secret)
            self.assertFalse(dst.exists())

    def test_restart_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"device.secret"; save_secret(p,self.secret)
            restarted=load_secret(p)
            self.assertEqual(decrypt_bytes(encrypt_bytes(b"restart",self.secret,33),restarted),b"restart")

    def test_secure_handling_previous_period_is_explicit(self):
        e=encrypt_bytes(b"old",self.secret,4)
        self.assertEqual(decrypt_bytes(e,self.secret,allowed_periods={4}),b"old")
        with self.assertRaises(EnvelopeError): decrypt_bytes(e,self.secret,allowed_periods={5})
        # Deterministic time-derived keys can be re-derived; no claim of erasure/forward secrecy.
        self.assertEqual(derive_wrap_key(self.secret,b"s"*32,b"f"*16,4),derive_wrap_key(self.secret,b"s"*32,b"f"*16,4))

    def test_offline_provisioning_roundtrip_and_confirmation(self):
        s=generate_secret(); self.assertEqual(len(s),32)
        self.assertEqual(decode_secret(encode_secret(s)),s)
        self.assertTrue(confirm_devices(s,decode_secret(encode_secret(s))))
        self.assertFalse(confirm_devices(s,b"x"*32))

    def test_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/"in.txt"; enc=Path(d)/"data.ssce"; out=Path(d)/"out.txt"
            src.write_bytes(b"file roundtrip"); encrypt_file(src,enc,self.secret,22); decrypt_file(enc,out,self.secret)
            self.assertEqual(out.read_bytes(),src.read_bytes())

if __name__ == "__main__": unittest.main()
