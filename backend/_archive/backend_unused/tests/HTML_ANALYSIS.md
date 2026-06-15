# HTML 피싱 분석 테스트

## 개요

URL 분석(0~60점) + HTML 분석(0~40점) = 최종 점수(0~100점) 구조로 피싱 위험도를 판단한다.

참고 명세: `피싱 HTML 구조 정의서`

---

## 탐지 시그널

### 필수 시그널

| 시그널 | 조건 | 점수 |
|--------|------|------|
| 로그인 폼 + 외부 action | 비밀번호 입력폼이 다른 도메인으로 데이터 전송 | +40 (즉시 HIGH) |
| 비밀번호 폼 + SSL 없음 | 비밀번호 입력폼이 HTTP 페이지에 존재 | +30 |

필수 시그널 1 감지 시 나머지 시그널 분석 없이 즉시 종료.

### 보조 시그널

| 시그널 | 조건 | 점수 |
|--------|------|------|
| 숨겨진 iframe | `display:none` 또는 width/height=0 | +20 |
| 외부 링크 비율 | 70~90% | +20 |
| 외부 링크 비율 | 90% 이상 | +30 |
| 금융정보 입력 필드 | 카드번호·계좌번호·주민번호 관련 input | +20 |
| 이미지만 존재 | 텍스트 100자 미만 + 이미지 존재 | +25 |
| 텍스트 대비 이미지 비율 | 100자당 이미지 1개 초과 | +15 |
| 자동 리다이렉트 | `window.location` 패턴 | +15 |
| Null 앵커 비율 | `href="#"` 등 34% 이상 | +15 |
| 팝업 생성 | `window.open()` | +10 |

HTML 점수는 최대 40점으로 캡핑.

---

## 등급 기준

최종 점수는 높을수록 안전 (프론트엔드 기준).

| 등급 | 점수 구간 | 색상 |
|------|-----------|------|
| 🟢 SAFE | 80~100 | 녹색 |
| 🟡 CAUTION | 50~79 | 노란색 |
| 🟠 WARNING | 20~49 | 주황색 |
| 🔴 DANGER | 0~19 | 빨간색 |

단, 필수 시그널 1(로그인 폼 + 외부 action) 감지 시 점수 무관하게 즉시 DANGER.

---

## 테스트 실행

### 전체 테스트

```bash
python -m pytest backend/tests/test_html_logic.py -v
```

### URL 직접 입력 테스트

```bash
TEST_URL=https://example.com python -m pytest backend/tests/test_html_logic.py::test_real_url_custom -v -s
```

`-s` 옵션을 붙이면 시그널별 결과가 출력된다.

### 테스트 예시

```bash
# 정상 사이트
TEST_URL=https://www.naver.com python -m pytest backend/tests/test_html_logic.py::test_real_url_custom -v -s

# 구글 피싱 테스트 페이지 (비밀번호 폼 + HTTP → +30점)
TEST_URL=http://testsafebrowsing.appspot.com/s/phishing.html python -m pytest backend/tests/test_html_logic.py::test_real_url_custom -v -s
```

---

## 응답 필드

`POST /api/scan/url` 응답에 아래 필드가 추가된다.

| 필드 | 타입 | 설명 |
|------|------|------|
| `url_score` | int | URL 분석 점수 (0~60) |
| `html_score` | int | HTML 분석 점수 (0~40) |
| `final_score` | int | 최종 점수 (0~100) |
| `risk_level` | string | HIGH / MEDIUM / LOW |
| `html_analysis` | object | 시그널별 세부 결과 |
| `html_available` | bool | HTML 수집 성공 여부 |
