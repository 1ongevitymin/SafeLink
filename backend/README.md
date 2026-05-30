## SafeLink 백엔드 실행 가이드

### 1단계 : 프로젝트 클론 및 브랜치 이동

```bash
git clone https://github.com/simcap2026/SafeLink2026.git
cd SafeLink2026
git checkout -b feature/ai-be-integration origin/feature/ai-be-integration
```

<br>

### 2단계 : 가상환경 생성 및 활성화

`backend/` 폴더에서 실행

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
```

<br>

### 3단계 : 라이브러리 설치 + AI 파이프라인 실행

`data/sources` 다운로드 전 `data/README.md` 확인 필수

**방법 1 : 자동 실행 (권장)**

`SafeLink2026/backend/` 에서 실행

```bash
python run_pipeline.py
```

**방법 2 : 수동 실행**

`SafeLink2026/backend/` 에서 순서대로 실행

```bash
# 라이브러리 설치
python -m pip install --upgrade pip
pip install -r requirements.txt

# 화이트/블랙리스트 생성
python make_lists.py

# 학습 데이터셋 생성
python build_binary_dataset_new.py \
  --data-dir data/sources \
  --combined-csv data/combined_binary_urls_new.csv \
  --curated-legit-csv data/legit_curated_urls.csv \
  --split-mode group \
  --split-search-trials 220 \
  --hard-negative-per-group 240 \
  --hard-positive-per-group 220 \
  --log-level INFO

# Korea 피쳐 추가
python analysis/add_features.py

# LightGBM 모델 학습
python train_lgbm.py
```

<br>

### 4단계 : .env 파일 생성

`backend/backend/.env` 위치에 파일 생성

```
SafeLink2026/
 └ backend/
    └ backend/
       ├ app/
       ├ migrations/
       └ .env
```

아래 내용을 참고해 로컬 환경에 맞게 값 입력

```
DATABASE_URL=postgresql://DB유저명:DB비밀번호@localhost:5432/DB이름
SECRET_KEY=임의문자열
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440

SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=앱비밀번호(공백제거)
EMAIL_FROM=your-email@gmail.com

REPORT_SCHEDULE_HOUR=9
REPORT_SCHEDULE_MINUTE=0
REPORT_RECENT_SCAN_LIMIT=5

SAFE_BROWSING_ENABLED=true
SAFE_BROWSING_API_KEY=구글클라우드발급키
SAFE_BROWSING_TIMEOUT=3
SAFE_BROWSING_CLIENT_ID=safelink
SAFE_BROWSING_CLIENT_VERSION=1.0

GROQ_API_KEY=groq발급키
GROQ_MODEL=llama-3.3-70b-versatile
GROQ_REPORT_ENABLED=true
```

**직접 수정해야 하는 항목**

| 항목 | 해야 할 일 |
| --- | --- |
| `DATABASE_URL` | DB 유저명 / 비밀번호 / DB이름 수정 |
| `SECRET_KEY` | 임의 문자열로 교체 |
| `SMTP_USER` / `EMAIL_FROM` | 본인 Gmail 주소 입력 |
| `SMTP_PASSWORD` | Gmail 앱 비밀번호 발급 후 입력 |
| `SAFE_BROWSING_API_KEY` | Google Cloud에서 발급 후 입력 |
| `GROQ_API_KEY` | console.groq.com에서 발급 후 입력 |

<br>

### 5단계 : safelink 데이터베이스 생성

PostgreSQL 설치 후 환경변수에 PostgreSQL bin 경로 등록 필요. 환경에 따라 utf-8 인코딩 에러가 발생할 수 있음.

```bash
# 초기 1회만 실행
psql -U postgres -c "CREATE DATABASE safelink;"
```

생성 후 테이블 목록 확인

```bash
psql -U postgres
\c safelink
\dt
```

<br>

### 6단계 : CSV import

`SafeLink2026/backend/backend/` 폴더에서 실행

```bash
python import_csv_policies.py
```

정상 결과

```
=== Import Start ===
[OK] tables created or already exist
[OK] admin user created
[DONE] blacklist.csv → created=43767, skipped=0
[DONE] whitelist.csv → created=245711, skipped=0
[OK] cache cleared
=== Import Finished ===
```

<br>

### 7단계 : 서버 실행

`SafeLink2026/backend/backend/` 폴더에서 실행

```bash
run
```

또는

```bash
python -m uvicorn app.main:app --reload
```

접속 주소

- http://127.0.0.1:8001 → 404 (정상)
- http://127.0.0.1:8001/docs → 200 (API 문서)

<br>

### 8단계 : 관리자 계정 생성

**회원가입 후 DB에서 권한 부여**

먼저 일반 회원가입으로 계정을 생성한 뒤 psql에서 실행

```bash
psql -U postgres
\c safelink
```

```sql
UPDATE users SET is_admin = true WHERE email = '본인이메일@example.com';
```