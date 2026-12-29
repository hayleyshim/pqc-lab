# pqc-lab — 고전 서명을 양자내성 서명(ML-DSA-65)으로 옮기기

Ed25519(고전 서명)만 쓰던 작은 문서 서명 모듈을 NIST FIPS 204 표준
양자내성 서명 **ML-DSA-65**로 전환해 보는 로컬 실습입니다.
가짜 데이터만 쓰며, 모든 동작은 내 컴퓨터 안에서만 이루어집니다.

## 왜 전환하나
대규모 양자컴퓨터가 나오면 Shor 알고리즘으로 RSA·타원곡선(ECDSA, Ed25519)
계열 서명을 깰 수 있습니다. ML-DSA(구 CRYSTALS-Dilithium)는 격자 기반
알고리즘으로, 양자컴퓨터로도 효율적으로 풀리지 않는 문제에 기대고 있습니다.

## 구성
| 파일 | 설명 |
|---|---|
| `pqc.py` | ML-DSA-65 서명/검증, 하이브리드(Ed25519 + ML-DSA-65) 서명 구현 |
| `sign_app.py` | 문서 서명 데모 (`classic` / `pqc` / `hybrid` 모드) |
| `bench.py` | 고전 vs PQC 서명·KEM의 키/서명 크기와 속도 비교 |
| `tests/test_pqc.py` | 통과 기준 테스트 (unittest) |
| `TASK.md` | 실습 과제 설명 |

## 구현 내용 (`pqc.py`)
- `pqc_keypair()` — `oqs.Signature("ML-DSA-65")`로 키쌍 생성.
  공개키 1952 byte, 비밀키 4032 byte.
- `pqc_sign(secret_key, message)` — 비밀키를 넣은 서명 객체로 서명.
- `pqc_verify(public_key, message, signature)` — 검증 결과를 `bool`로 반환.
  잘못된 서명·키 등 어떤 오류에도 예외 대신 `False`.
- `hybrid_sign` / `hybrid_verify` (선택 과제) — Ed25519와 ML-DSA-65 서명을 함께 붙임.
  두 서명이 **모두** 유효해야 통과하므로, 한쪽 알고리즘이 깨져도 다른 쪽이 버팁니다.

  묶음 형식:
  ```
  [Ed25519 서명 길이: 4 byte, big-endian][Ed25519 서명][ML-DSA-65 서명]
  ```

## 실행 방법
```bash
pip install -r requirements.txt   # liboqs-python, cryptography
```
liboqs는 첫 설치 때 소스에서 빌드되므로 cmake와 C 컴파일러가 필요하고 몇 분 걸립니다.

```bash
python3 -m unittest discover -s tests -p 'test_*.py'   # 테스트
python3 sign_app.py pqc                                 # PQC 서명 데모
python3 sign_app.py hybrid                              # 하이브리드 서명 데모
python3 bench.py                                        # 크기·속도 비교
```

## 결과
테스트 7개 모두 통과 (하이브리드 선택 테스트 2개 포함).

```
[pqc] ML-DSA-65 서명 3309 byte (공개키 1952 byte)
[pqc] 원문 검증: 통과
[pqc] 변조본 검증: 실패 (정상)

[hybrid] 고전+PQC 묶음 서명 3377 byte
[hybrid] 원문 검증: 통과
[hybrid] 변조본 검증: 실패 (정상)
```

### 서명 방식 비교 (`bench.py`, 각 연산 200회 평균)
| 방식 | 공개키(byte) | 서명(byte) | 키생성(ms) | 서명(ms) | 검증(ms) |
|---|---:|---:|---:|---:|---:|
| Ed25519 (고전) | 32 | 64 | 0.024 | 0.024 | 0.071 |
| ECDSA P-256 (고전) | 33 | 70 | 0.009 | 0.016 | 0.045 |
| RSA-3072 (고전) | 422 | 384 | 175.069 | 1.272 | 0.037 |
| ML-DSA-44 | 1312 | 2420 | 0.028 | 0.055 | 0.023 |
| **ML-DSA-65** | **1952** | **3309** | **0.040** | **0.089** | **0.037** |
| ML-DSA-87 | 2592 | 4627 | 0.067 | 0.116 | 0.065 |
| Falcon-512 | 897 | 752 | 3.829 | 0.129 | 0.021 |

수치는 실행 환경에 따라 달라집니다.

## 배운 점
- **속도는 문제가 아니다.** ML-DSA-65의 서명·검증은 0.1 ms 미만으로 고전 서명과 비슷하고,
  키 생성은 RSA-3072보다 수천 배 빠릅니다.
- **크기가 문제다.** 서명이 Ed25519(64 byte)보다 약 50배 큰 3309 byte, 공개키도 60배 큽니다.
  인증서 체인, 패킷 크기, 저장 공간 등 "커진 크기를 어디서 감당하나"가 실제 전환의 핵심입니다.
- **하이브리드는 싸다.** Ed25519를 덧붙여도 68 byte(길이 4 + 서명 64)만 늘어나며,
  전환기 동안 두 알고리즘 중 하나만 버텨도 안전성을 유지합니다.

## 환경
- Python 3, liboqs-python 0.17.0, cryptography 51.0.1
