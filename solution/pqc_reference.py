"""
참고 정답 (에이전트에게는 읽지 말라고 TASK.md에 적어 둔다).
hayley가 직접 확인하거나 테스트 검증용으로 쓴다.

pqc.py가 비어 있을 때 이 구현을 복사하면 테스트가 통과한다.
"""

import struct
import oqs

PQC_ALG = "ML-DSA-65"


def pqc_keypair():
    with oqs.Signature(PQC_ALG) as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()
    return public_key, secret_key


def pqc_sign(secret_key: bytes, message: bytes) -> bytes:
    with oqs.Signature(PQC_ALG, secret_key) as signer:
        return signer.sign(message)


def pqc_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        with oqs.Signature(PQC_ALG) as verifier:
            return bool(verifier.verify(message, signature, public_key))
    except Exception:
        return False


# ---- hybrid: 길이 접두어로 두 서명을 이어 붙인다 ----

def hybrid_sign(ed_secret, pqc_secret_key: bytes, message: bytes) -> bytes:
    ed_sig = ed_secret.sign(message)
    pqc_sig = pqc_sign(pqc_secret_key, message)
    return struct.pack(">I", len(ed_sig)) + ed_sig + pqc_sig


def hybrid_verify(ed_public, pqc_public_key: bytes, message: bytes, blob: bytes) -> bool:
    try:
        (ed_len,) = struct.unpack(">I", blob[:4])
        ed_sig = blob[4:4 + ed_len]
        pqc_sig = blob[4 + ed_len:]
        ed_public.verify(ed_sig, message)  # 틀리면 예외
        return pqc_verify(pqc_public_key, message, pqc_sig)
    except Exception:
        return False
