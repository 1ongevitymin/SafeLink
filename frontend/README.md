## SafeLink2026 프론트엔드 실행 가이드

### 1단계 : 환경변수 파일 생성

`src` 밖에 `.env.local` 파일 생성 후 구글 Client ID 입력

```
VITE_GOOGLE_CLIENT_ID=여기에 입력
```

<br>

### 2단계 : 패키지 설치

```bash
npm install
npm install chart.js
npm install axios
npm install framer-motion
npm audit fix
npm install @react-oauth/google
```

<br>

### 3단계 : 백엔드 연동

백엔드 실행 가이드 참고

로컬호스트 : http://localhost:5173/

<br>

### 4단계 : 개발 서버 실행

```bash
npm run dev
```

<br>

### 5단계 : 확장 프로그램 로드

**Chrome**

1. `chrome://extensions/` 접속
2. 개발자 모드 ON
3. 압축해제된 프로그램 로드 → `phishing-detector` 로드

**Edge**

1. `edge://extensions/` 접속
2. 이후 Chrome과 동일

<br>

### 6단계 : JWT 인증 토큰 설정

1. http://localhost:8001/docs# 접속
2. `login` 항목에서 Try it out 클릭
3. `username`, `password` 입력 후 토큰 발급
4. 팝업 창 설정 → JWT 인증 토큰에 입력
