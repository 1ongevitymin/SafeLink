# SafeLink 프론트엔드 실행 가이드

명령은 Windows cmd 기준입니다. [백엔드](../backend/README.md)를 먼저 실행하세요.

## 1. 준비

Node.js 20.19 이상(20 버전대) 또는 22.12 이상

## 2. 환경변수

`frontend\.env.local` 파일을 만들고 Google 로그인용 Client ID를 입력합니다.

```
VITE_GOOGLE_CLIENT_ID=발급받은_Client_ID
```

## 3. 웹 실행

```bat
cd frontend
npm install
npm run dev
```

http://localhost:5173 에서 확인합니다. `/api` 요청은 `http://127.0.0.1:8001`로 전달됩니다.

## 4. 확장 프로그램 설치

1. `chrome://extensions` 또는 `edge://extensions`에 접속합니다.
2. 개발자 모드를 켭니다.
3. 압축해제된 확장 프로그램 로드를 눌러 `frontend\phishing-detector` 폴더를 선택합니다.

## 5. 인증 토큰 입력

1. http://localhost:8001/docs 의 `POST /api/auth/login`에서 이메일(`username`)과 비밀번호로 로그인합니다.
2. 응답의 `access_token`을 복사합니다.
3. 확장 프로그램 팝업의 설정에서 JWT 인증 토큰에 붙여 넣고 저장합니다.

차단 화면은 웹 서비스를 사용하므로 `npm run dev`가 켜져 있어야 합니다.
