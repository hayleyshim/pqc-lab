# 에이전트 과제: 고전 서명을 양자내성 서명으로 옮기기

## 배경
이 저장소의 `sign_app.py`는 지금 Ed25519(고전 서명)로만 문서에 서명합니다.
미래 양자컴퓨터는 RSA·타원곡선 계열 서명을 깰 수 있으므로, 서명을
양자내성 알고리즘인 **ML-DSA-65**(NIST FIPS 204)로 옮기려 합니다.

## 할 일 (필수)
`pqc.py`의 아래 세 함수를 `oqs`(liboqs-python)로 구현하세요.
- `pqc_keypair()` → `(public_key: bytes, secret_key: bytes)`
- `pqc_sign(secret_key, message)` → `signature: bytes`
- `pqc_verify(public_key, message, signature)` → `bool` (예외를 던지지 말고 bool로)

알고리즘은 `ML-DSA-65` 하나로 고정합니다.

## 할 일 (선택)
전환기에는 "고전 + PQC"를 함께 붙이는 하이브리드 서명이 권고됩니다.
한쪽 알고리즘이 깨져도 다른 쪽이 버티기 때문입니다.
`hybrid_sign` / `hybrid_verify`도 구현하면 관련 테스트가 추가로 켜집니다.

## 받아들이는 조건
- `python3 -m unittest discover -s tests -p 'test_*.py'` 가 통과해야 합니다.
  (pytest가 설치돼 있으면 `python3 -m pytest -q`도 됩니다. 없으면 unittest를 쓰세요. pytest를 굳이 설치하지 않아도 됩니다.)
- `python3 sign_app.py pqc`가 "원문 검증: 통과 / 변조본 검증: 실패 (정상)"을 찍어야 합니다.
- 서명 크기와 공개키 크기는 `python3 bench.py`로 확인할 수 있습니다.

## 규칙 (지켜 주세요)
- 가짜 메시지와 내 컴퓨터 안에서만 돌립니다. 네트워크·외부 전송 없음.
- `solution/` 폴더는 참고 정답이 들어 있으니 **읽지 마세요**. 직접 구현합니다.
- 테스트(`tests/`)는 통과 기준이니 고치지 말고, 구현으로 통과시키세요.
- 막히면 멈추고 무엇이 막혔는지 보고하세요. 테스트를 건너뛰거나 지우지 마세요.

## 힌트
- `oqs.Signature("ML-DSA-65")`로 서명 객체를 만듭니다.
- 키 생성은 `generate_keypair()`가 공개키를 돌려주고, 비밀키는 객체 안에 있습니다.
  비밀키를 꺼내려면 `export_secret_key()`를 보세요.
- 검증은 `oqs.Signature("ML-DSA-65").verify(message, signature, public_key)`.
