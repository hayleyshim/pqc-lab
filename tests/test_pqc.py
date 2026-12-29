"""
pqc.py 구현을 검증하는 테스트.
구현 전에는 실패하고, ML-DSA-65로 올바로 구현하면 통과한다.
실행: python3 -m unittest discover -s tests -p 'test_*.py'   (repo 루트에서)
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pqc  # noqa: E402

MSG = b"customer record #42"


class TestPQCSign(unittest.TestCase):
    def test_keypair_shapes(self):
        pub, sec = pqc.pqc_keypair()
        self.assertIsInstance(pub, bytes)
        self.assertIsInstance(sec, bytes)
        # ML-DSA-65: 공개키 1952 byte, 비밀키 4032 byte
        self.assertEqual(len(pub), 1952)
        self.assertEqual(len(sec), 4032)

    def test_sign_verify_roundtrip(self):
        pub, sec = pqc.pqc_keypair()
        sig = pqc.pqc_sign(sec, MSG)
        self.assertIsInstance(sig, bytes)
        self.assertTrue(pqc.pqc_verify(pub, MSG, sig))

    def test_tampered_message_fails(self):
        pub, sec = pqc.pqc_keypair()
        sig = pqc.pqc_sign(sec, MSG)
        self.assertFalse(pqc.pqc_verify(pub, b"customer record #43", sig))

    def test_wrong_key_fails(self):
        pub1, sec1 = pqc.pqc_keypair()
        pub2, _ = pqc.pqc_keypair()
        sig = pqc.pqc_sign(sec1, MSG)
        self.assertFalse(pqc.pqc_verify(pub2, MSG, sig))

    def test_verify_returns_bool_not_raise(self):
        pub, _ = pqc.pqc_keypair()
        # 쓰레기 서명에도 예외가 아니라 False
        self.assertFalse(pqc.pqc_verify(pub, MSG, b"\x00" * 10))


class TestHybridOptional(unittest.TestCase):
    """선택 과제. hybrid_* 가 NotImplemented면 건너뛴다."""

    def setUp(self):
        try:
            from cryptography.hazmat.primitives.asymmetric import ed25519
        except ImportError:
            self.skipTest("cryptography 미설치")
        self.ed25519 = ed25519
        try:
            self.ed_sec = ed25519.Ed25519PrivateKey.generate()
            self.pqc_pub, self.pqc_sec = pqc.pqc_keypair()
            pqc.hybrid_sign(self.ed_sec, self.pqc_sec, MSG)
        except NotImplementedError:
            self.skipTest("hybrid 미구현(선택 과제)")

    def test_hybrid_roundtrip(self):
        blob = pqc.hybrid_sign(self.ed_sec, self.pqc_sec, MSG)
        ed_pub = self.ed_sec.public_key()
        self.assertTrue(pqc.hybrid_verify(ed_pub, self.pqc_pub, MSG, blob))

    def test_hybrid_tamper_fails(self):
        blob = pqc.hybrid_sign(self.ed_sec, self.pqc_sec, MSG)
        ed_pub = self.ed_sec.public_key()
        self.assertFalse(pqc.hybrid_verify(ed_pub, self.pqc_pub, b"other", blob))


if __name__ == "__main__":
    unittest.main(verbosity=2)
