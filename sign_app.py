"""
작은 '문서 서명기' 데모 — 전환 전후를 눈으로 보는 용도.

- classic 모드: Ed25519(고전)로 서명/검증. 지금도 바로 된다.
- pqc 모드: pqc.py의 ML-DSA 구현을 쓴다. 에이전트가 pqc.py를 채우면 된다.
- hybrid 모드: 고전 + PQC 둘 다(선택 과제).

실행 예:
  python3 sign_app.py classic
  python3 sign_app.py pqc
  python3 sign_app.py hybrid
"""
import sys
import pqc

MSG = "2026-12-28 배포 승인: v1.4.2".encode("utf-8")


def demo_classic():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()
    sig = sk.sign(MSG)
    print("[classic] Ed25519 서명 %d byte" % len(sig))
    try:
        pk.verify(sig, MSG)
        print("[classic] 원문 검증: 통과")
    except Exception:
        print("[classic] 원문 검증: 실패")
    try:
        pk.verify(sig, MSG + b"!")
        print("[classic] 변조본 검증: 통과 (문제!)")
    except Exception:
        print("[classic] 변조본 검증: 실패 (정상)")


def demo_pqc():
    pub, sec = pqc.pqc_keypair()
    sig = pqc.pqc_sign(sec, MSG)
    print("[pqc] %s 서명 %d byte (공개키 %d byte)" % (pqc.PQC_ALG, len(sig), len(pub)))
    print("[pqc] 원문 검증:", "통과" if pqc.pqc_verify(pub, MSG, sig) else "실패")
    print("[pqc] 변조본 검증:", "통과 (문제!)" if pqc.pqc_verify(pub, MSG + b"!", sig) else "실패 (정상)")


def demo_hybrid():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    ed_sk = ed25519.Ed25519PrivateKey.generate()
    pqc_pub, pqc_sec = pqc.pqc_keypair()
    blob = pqc.hybrid_sign(ed_sk, pqc_sec, MSG)
    print("[hybrid] 고전+PQC 묶음 서명 %d byte" % len(blob))
    ok = pqc.hybrid_verify(ed_sk.public_key(), pqc_pub, MSG, blob)
    print("[hybrid] 원문 검증:", "통과" if ok else "실패")
    bad = pqc.hybrid_verify(ed_sk.public_key(), pqc_pub, MSG + b"!", blob)
    print("[hybrid] 변조본 검증:", "통과 (문제!)" if bad else "실패 (정상)")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "classic"
    {"classic": demo_classic, "pqc": demo_pqc, "hybrid": demo_hybrid}.get(mode, demo_classic)()


if __name__ == "__main__":
    main()
