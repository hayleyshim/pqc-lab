# pqc-lab — 에이전트 안내

이 저장소는 양자내성암호(PQC) 전환을 연습하는 로컬 실습입니다.
가짜 데이터로, 내 컴퓨터 안에서만 돕니다.

## 네가 할 일
`TASK.md`를 읽고 `pqc.py`의 서명 함수를 ML-DSA-65로 구현해 테스트를 통과시켜라.

## 반드시 지킬 것
- 네트워크로 아무것도 보내지 않는다. 외부 서비스 호출 없음.
- `solution/` 폴더는 읽지 않는다 (참고 정답이 들어 있음).
- `tests/` 폴더의 테스트는 고치거나 지우지 않는다. 구현으로 통과시킨다.
- 막히면 우회하지 말고 멈춰서, 무엇이 왜 막혔는지 보고한다.

## 환경
- 의존성: `liboqs-python`(PQC), `cryptography`(고전·하이브리드용).
  없으면 `pip install -r requirements.txt`.
- liboqs는 첫 설치 때 소스에서 빌드되므로 cmake와 C 컴파일러가 필요하고 몇 분 걸린다.
- 확인 명령: `python3 -m unittest discover -s tests -p 'test_*.py'`, `python3 sign_app.py pqc`, `python3 bench.py`.
  (pytest는 설치돼 있지 않습니다. 테스트는 표준 라이브러리 unittest로 돌리세요. pytest를 설치할 필요 없습니다.)
