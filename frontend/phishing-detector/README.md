# PhishGuard - 피싱 사이트 탐지 Chrome/Edge 확장 프로그램

## 📁 프로젝트 구조

```
phishing-detector/
├── manifest.json                    # Manifest V3 설정
├── icons/                           # 확장 프로그램 아이콘 (자동 생성)
│   ├── icon16.png
│   ├── icon32.png
│   ├── icon48.png
│   └── icon128.png
├── background/
│   ├── service-worker.js            # 핵심 백그라운드 로직 (URL 감지, API 호출)
│   ├── api-service.js               # 백엔드 API 통신 모듈
│   ├── storage-service.js           # chrome.storage 래퍼
│   └── config.js                    # 설정 값 (API URL, 타임아웃 등)
├── popup/
│   ├── popup.html                   # 팝업 UI
│   ├── popup.css                    # 다크 사이버 테마 스타일
│   └── popup.js                     # 팝업 인터랙션 로직
└── warning/
    ├── warning.html                 # 위험 사이트 경고 페이지
    ├── warning.css                  # 경고 페이지 스타일
    └── warning.js                   # 경고 페이지 동작 (파라미터 파싱, 버튼)
```

---

## 🚀 설치 방법

### 1. 아이콘 생성 (최초 1회)

```bash
python3 generate_icons.py
```

### 2. 백엔드 API URL 설정

`background/config.js` 파일에서 실제 서버 주소로 변경:

```javascript
API_BASE_URL: 'https://your-api-server.com',  // ← 여기 수정
```

### 3. 크롬 설치

1. `chrome://extensions` 접속
2. 우상단 **개발자 모드** 활성화
3. **압축 해제된 확장 프로그램 로드** 클릭
4. `phishing-detector/` 폴더 선택

### 4. 엣지(Edge) 설치

1. `edge://extensions` 접속
2. **개발자 모드** 활성화
3. **압축되지 않은 파일 로드** 클릭
4. `phishing-detector/` 폴더 선택

---

## ⚙️ 초기 설정

확장 프로그램 설치 후:

1. 브라우저 툴바의 **PhishGuard 아이콘** 클릭
2. 우상단 ⚙ **설정** 버튼 클릭
3. **JWT 인증 토큰** 입력 후 저장

---

## 🔍 작동 방식

### URL 감지 시점

| 이벤트 | 설명 |
|--------|------|
| `tabs.onActivated` | 탭 전환 시 |
| `tabs.onUpdated` (status: complete) | 페이지 로딩 완료 시 |
| `webNavigation.onHistoryStateUpdated` | SPA 내부 라우팅 변경 시 |

### 처리 흐름

```
URL 감지
  └─ 필터링 (chrome://, about:, file:// 등 제외)
       └─ 캐시 확인 (5분 TTL)
            ├─ 캐시 HIT → 결과 바로 사용
            └─ 캐시 MISS → API 호출
                  └─ POST /api/scan/url
                        └─ 결과 처리
                              ├─ SAFE      → 배지: ✓ (초록)
                              ├─ SUSPICIOUS → 배지: ! (노랑)
                              └─ DANGER    → 배지: ✕ (빨강) + 경고 페이지 리다이렉트
```

### 배지 상태

| 상태 | 배지 | 색상 |
|------|------|------|
| 스캔 중 | `...` | 파란색 |
| 안전 (SAFE) | `✓` | 초록색 |
| 의심 (SUSPICIOUS) | `!` | 노란색 |
| 위험 (DANGER) | `✕` | 빨간색 |
| 오류 | `E` | 회색 |

---

## 📡 API 명세

### 요청

```http
POST /api/scan/url
Authorization: Bearer <JWT_TOKEN>
Content-Type: application/json

{
  "url": "https://example.com"
}
```

### 응답

```json
{
  "level": "SAFE | SUSPICIOUS | DANGER",
  "safety_score": 85,
  "risk_score": 0.15,
  "prediction_label": "safe | phishing",
  "rule_reasons": "탐지 이유 텍스트"
}
```

---

## 🔒 보안 & 제한

- **Manifest V3** 사용 (Service Worker 기반)
- JWT 토큰은 `chrome.storage.local`에 안전하게 보관
- 스캔 캐시 TTL: 5분 (중복 API 호출 방지)
- 캐시 최대 크기: URL 100개
- API 요청 타임아웃: 10초
- `chrome://`, `about:`, `file://` 등 내부 URL 자동 제외

---

## 🧪 테스트 방법

개발 중 실제 API 없이 테스트하려면 `background/api-service.js`의 `scanUrl` 메서드를
Mock 데이터를 반환하도록 임시 수정:

```javascript
async scanUrl(url) {
  // Mock 응답 (테스트용)
  return {
    level: 'DANGER',
    safety_score: 15,
    risk_score: 0.92,
    prediction_label: 'phishing',
    rule_reasons: '의심스러운 도메인 패턴, SSL 인증서 불일치',
    scanned_at: Date.now()
  };
}
```
