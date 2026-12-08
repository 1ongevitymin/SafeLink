# SafeLink 백엔드 실행 가이드

명령은 Windows cmd 기준입니다.

## 1. 준비

- Python 3.11 이상
- PostgreSQL (`psql` 경로를 환경변수에 등록)
- 학습 데이터: [data/README.md](./data/README.md)를 따라 `backend\data\sources\`에 저장

## 2. 가상환경, 라이브러리, 모델 학습

```bat
git clone https://github.com/1ongevitymin/SafeLink.git
cd SafeLink\backend
python -m venv .venv
.venv\Scripts\activate
python run_pipeline.py
```

`run_pipeline.py`는 라이브러리 설치, 허용/차단 목록 생성, 데이터셋 생성, 피처 추가, LightGBM 학습을 차례로 실행합니다.

## 3. 환경변수

```bat
cd backend
copy .env.example .env
```

| 항목 | 입력할 값 |
| --- | --- |
| `DATABASE_URL` | DB 사용자, 비밀번호, DB 이름 |
| `SECRET_KEY` | 임의의 긴 문자열 |
| `SMTP_USER`, `EMAIL_FROM` | 발신 Gmail 주소 |
| `SMTP_PASSWORD` | Gmail 앱 비밀번호 |
| `SAFE_BROWSING_API_KEY` | Google Cloud에서 발급한 키 |
| `GROQ_API_KEY` | console.groq.com에서 발급한 키 |

## 4. 데이터베이스

위치: `backend\backend`

```bat
psql -U postgres -c "CREATE DATABASE safelink;"
python import_csv_policies.py
```

`import_csv_policies.py`는 테이블을 만들고 허용/차단 목록을 가져옵니다.

> **주의:** 이 스크립트는 관리자 계정 `admin@test.com` / `test1234`도 만듭니다. 로컬 시험용이므로 외부에 공개하는 서버에서는 반드시 삭제하거나 비밀번호를 바꾸세요.

## 5. 서버 실행

위치: `backend\backend`

```bat
run.bat
```

`run.bat`은 8001 포트로 서버를 켭니다. API 문서는 http://localhost:8001/docs 에서 확인합니다.

## 6. 관리자 권한 부여

회원가입한 계정에 권한을 주려면 실행합니다.

```bat
psql -U postgres -d safelink -c "UPDATE users SET is_admin = true WHERE email = '본인이메일@example.com';"
```

## 7. 예약 작업

| 시각 (한국) | 작업 |
| --- | --- |
| 매일 09:00 (`.env`로 변경 가능) | 사용자별 통계 리포트 메일 |
| 매일 03:00 | 모델 재학습 조건 확인 (`retrain_pipeline.py`) |

재학습 스크립트가 DB의 새 정책을 읽으려면 `DB_USER`, `DB_PASSWORD` 등의 환경변수가 따로 필요합니다.
