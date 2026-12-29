"""
양자내성암호(PQC) vs 고전 암호 비교 벤치마크.

목적: "PQC는 지금 쓸 수 있다. 다만 키와 서명이 더 크고 속도가 다르다"를
      실제 숫자로 보여 준다. 이 숫자가 전환의 진짜 비용이다.

localhost도 네트워크도 쓰지 않는다. 순수 계산만 한다.
실행: python3 bench.py
의존성: liboqs-python (PQC), cryptography (고전, 없으면 고전 줄은 건너뜀)
"""

import time
import statistics

try:
    import oqs
except ImportError:
    raise SystemExit(
        "liboqs-python이 필요합니다.  pip install liboqs-python 를 먼저 하세요.\n"
        "(첫 import 때 liboqs를 소스에서 빌드하므로 cmake와 C 컴파일러가 필요하고 몇 분 걸립니다.)"
    )

ROUNDS = 200  # 각 연산을 몇 번 돌려 평균을 낼지


def ms(seconds):
    return seconds * 1000.0


def time_op(fn, rounds=ROUNDS):
    """fn을 rounds번 돌려 1회 평균(ms)을 돌려준다."""
    samples = []
    for _ in range(rounds):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return ms(statistics.mean(samples))


# ---------------------------------------------------------------- 서명(sign)

def bench_pqc_sig(alg):
    with oqs.Signature(alg) as signer:
        d = signer.details
        keygen_ms = time_op(lambda: signer.generate_keypair())
        pub = signer.generate_keypair()  # 타이밍 뒤에 최종 키쌍을 고정(비밀키는 signer가 보관)
        msg = b"customer record #42"
        sig = signer.sign(msg)
        sign_ms = time_op(lambda: signer.sign(msg))
    with oqs.Signature(alg) as verifier:
        verify_ms = time_op(lambda: verifier.verify(msg, sig, pub))
    return {
        "name": alg,
        "pub": d["length_public_key"],
        "unit": d["length_signature"],  # 서명 크기
        "keygen": keygen_ms,
        "op1": sign_ms,
        "op2": verify_ms,
    }


def bench_classical_sig():
    """Ed25519, ECDSA P-256, RSA-3072 서명. cryptography 없으면 빈 리스트."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519, ec, rsa, padding
        from cryptography.hazmat.primitives import hashes, serialization
    except ImportError:
        return []
    rows = []
    msg = b"customer record #42"

    # Ed25519
    def ed_keygen():
        return ed25519.Ed25519PrivateKey.generate()
    k = ed_keygen()
    pub_bytes = k.public_key().public_bytes_raw()
    sig = k.sign(msg)
    rows.append({
        "name": "Ed25519 (고전)", "pub": len(pub_bytes), "unit": len(sig),
        "keygen": time_op(ed_keygen), "op1": time_op(lambda: k.sign(msg)),
        "op2": time_op(lambda: k.public_key().verify(sig, msg)),
    })

    # ECDSA P-256
    def ec_keygen():
        return ec.generate_private_key(ec.SECP256R1())
    k2 = ec_keygen()
    sig2 = k2.sign(msg, ec.ECDSA(hashes.SHA256()))
    pub2 = k2.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.CompressedPoint,
    )
    rows.append({
        "name": "ECDSA P-256 (고전)", "pub": len(pub2), "unit": len(sig2),
        "keygen": time_op(ec_keygen),
        "op1": time_op(lambda: k2.sign(msg, ec.ECDSA(hashes.SHA256()))),
        "op2": time_op(lambda: k2.public_key().verify(sig2, msg, ec.ECDSA(hashes.SHA256()))),
    })

    # RSA-3072 (keygen은 느려서 횟수를 줄인다)
    def rsa_keygen():
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    k3 = rsa_keygen()
    sig3 = k3.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    pub3 = k3.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    rows.append({
        "name": "RSA-3072 (고전)", "pub": len(pub3), "unit": len(sig3),
        "keygen": time_op(rsa_keygen, rounds=3),
        "op1": time_op(lambda: k3.sign(msg, padding.PKCS1v15(), hashes.SHA256())),
        "op2": time_op(lambda: k3.public_key().verify(sig3, msg, padding.PKCS1v15(), hashes.SHA256())),
    })
    return rows


# ---------------------------------------------------------------- 키 교환(KEM)

def bench_pqc_kem(alg):
    # encaps는 공개키만 있으면 되고, decaps는 비밀키를 쥔 쪽이 한다.
    with oqs.KeyEncapsulation(alg) as server:
        d = server.details
        keygen_ms = time_op(lambda: server.generate_keypair())
        pub = server.generate_keypair()  # 타이밍 뒤에 최종 키쌍을 고정(비밀키는 server가 보관)
        with oqs.KeyEncapsulation(alg) as client:
            ct, ss_c = client.encap_secret(pub)
            encap_ms = time_op(lambda: client.encap_secret(pub))
        ss_s = server.decap_secret(ct)
        decap_ms = time_op(lambda: server.decap_secret(ct))
        ok = (ss_c == ss_s)
    return {
        "name": alg + (" (OK)" if ok else " (MISMATCH!)"),
        "pub": d["length_public_key"],
        "unit": d["length_ciphertext"],  # 암호문 크기
        "keygen": keygen_ms,
        "op1": encap_ms,
        "op2": decap_ms,
    }


def print_table(title, rows, op1_label, op2_label, unit_label):
    print("\n## " + title)
    print("| 방식 | 공개키(byte) | %s(byte) | 키생성(ms) | %s(ms) | %s(ms) |"
          % (unit_label, op1_label, op2_label))
    print("|---|---:|---:|---:|---:|---:|")
    for r in rows:
        print("| %s | %d | %d | %.3f | %.3f | %.3f |" % (
            r["name"], r["pub"], r["unit"], r["keygen"], r["op1"], r["op2"]))


def main():
    print("# PQC vs 고전 암호 비교 (각 연산 %d회 평균)" % ROUNDS)

    sig_rows = bench_classical_sig()
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512"]:
        try:
            sig_rows.append(bench_pqc_sig(alg))
        except Exception as e:
            print("(건너뜀: %s - %s)" % (alg, e))
    print_table("디지털 서명", sig_rows, "서명", "검증", "서명")

    kem_rows = []
    for alg in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]:
        try:
            kem_rows.append(bench_pqc_kem(alg))
        except Exception as e:
            print("(건너뜀: %s - %s)" % (alg, e))
    print_table("키 교환(KEM)", kem_rows, "암호화", "복호화", "암호문")

    print("\n요약: PQC 서명은 공개키와 서명이 고전(Ed25519 64byte 서명)보다 수십 배 큽니다.")
    print("      그래서 전환은 '되나 안 되나'가 아니라 '커진 크기를 어디서 감당하나'의 문제입니다.")


if __name__ == "__main__":
    main()
