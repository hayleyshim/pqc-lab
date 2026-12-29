"""
PQC 서명 모듈 — 에이전트가 채울 부분.

이 과제는 "고전 서명(Ed25519)만 쓰던 작은 모듈을 양자내성 서명으로
옮긴다"입니다. 아래 네 함수를 liboqs(oqs)의 ML-DSA-65로 구현하세요.

규칙과 받아들이는 조건은 TASK.md 에 있습니다.
테스트: python3 -m unittest discover -s tests -p 'test_*.py'
구현 전에는 테스트가 실패합니다. 구현하면 통과해야 합니다.
"""

import struct

import oqs

PQC_ALG = "ML-DSA-65"  # NIST FIPS 204, 보안 수준 3


def pqc_keypair():
    """(public_key: bytes, secret_key: bytes) 를 돌려준다."""
    with oqs.Signature(PQC_ALG) as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()
    return bytes(public_key), bytes(secret_key)


def pqc_sign(secret_key: bytes, message: bytes) -> bytes:
    """secret_key로 message에 서명해 서명값(bytes)을 돌려준다."""
    with oqs.Signature(PQC_ALG, secret_key) as signer:
        return bytes(signer.sign(message))


def pqc_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """서명이 유효하면 True, 아니면 False. 예외를 던지지 말고 bool로 답한다."""
    try:
        with oqs.Signature(PQC_ALG) as verifier:
            return bool(verifier.verify(message, signature, public_key))
    except Exception:
        return False


# 선택 과제(hybrid): 고전 서명과 PQC 서명을 둘 다 붙여, 둘 중 하나의
# 암호가 깨져도 다른 하나가 버티게 한다. 전환기의 실제 권고 방식이다.

def hybrid_sign(ed_secret, pqc_secret_key: bytes, message: bytes) -> bytes:
    """
    Ed25519 서명과 PQC 서명을 합쳐 하나의 bytes로 돌려준다.
    ed_secret: cryptography의 Ed25519PrivateKey
    형식은 자유지만 hybrid_verify와 짝이 맞아야 한다.
    """
    # 형식: [Ed25519 서명 길이 4바이트 빅엔디언][Ed25519 서명][PQC 서명]
    ed_sig = ed_secret.sign(message)
    pqc_sig = pqc_sign(pqc_secret_key, message)
    return struct.pack(">I", len(ed_sig)) + ed_sig + pqc_sig


def hybrid_verify(ed_public, pqc_public_key: bytes, message: bytes, blob: bytes) -> bool:
    """두 서명이 모두 유효해야 True. ed_public: Ed25519PublicKey."""
    from cryptography.exceptions import InvalidSignature

    if len(blob) < 4:
        return False
    (ed_len,) = struct.unpack(">I", blob[:4])
    if len(blob) < 4 + ed_len:
        return False
    ed_sig = blob[4:4 + ed_len]
    pqc_sig = blob[4 + ed_len:]
    try:
        ed_public.verify(ed_sig, message)
    except InvalidSignature:
        return False
    return pqc_verify(pqc_public_key, message, pqc_sig)
