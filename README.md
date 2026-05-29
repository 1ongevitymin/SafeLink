## SafeLink2026

경기대학교 2026년도 1학기 AI컴퓨터공학부심화캡스톤디자인
<br>
**AI 기반 피싱 사이트 탐지 서비스**

<br>

### 팀원

**경기대학교 AI컴퓨터공학부 컴퓨터공학전공**
<br> 
[김민영](https://github.com/ulwozlo)
<br> 
[손서우](https://github.com/seowoo-1)

<br>

**경기대학교 AI컴퓨터공학부 인공지능전공**
<br>
[고도영](https://github.com/rhehdud)
<br>
[장수민](https://github.com/1ongevitymin) 
<br>
[최윤정](https://github.com/xeunc)

<br>

**경기대학교 AI컴퓨터공학부 SW안전보안전공**
<br>
[김하연](https://github.com/machkite) 

<br>

### 주요 기능 및 프로젝트 구조

**주요 기능**

| 기능 | 설명 |
| --- | --- |
| 수동 URL 검사 | 의심 URL을 직접 입력하여 즉시 피싱 여부 분석 |
| 실시간 탐지 | 크롬/Edge 확장 프로그램으로 현재 방문 페이지 자동 분석 |
| 2단계 분석 엔진 | URL 구조 AI 분석 (url_score 0 ~ 60) + HTML 규칙 기반 분석 (html_score 0 ~ 40) |
| 위험 등급 판정 | `final_score = 100 − (url_score + html_score)` 로 SAFE / CAUTION / WARNING / DANGER 4단계 판정 |
| 경보 및 리포트 | 위험 탐지 시 이메일 즉시 경보 + 주기적 보안 통계 리포트 발송 |
| 검사 이력 대시보드 | 검사 기록, 위험 탐지 통계, Safety Score 추이 시각화 |

**프로젝트 구조**

```
SafeLink2026/
 ├── backend/                       # AI 파이프라인 (LightGBM, 전처리, 학습)
 │    ├── backend/                  # FastAPI 서버
 │    │    ├── app/
 │    │    ├── migrations/
 │    │    └── .env
 │    ├── data/
 │    ├── models/
 │    └── requirements.txt
 └── frontend/                      # React 웹 + 크롬/Edge 확장 프로그램
      ├── src/
      ├── phishing-detector/        # 확장 프로그램
      └── .env.local
```

### 기술 스택

| 분류 | 기술 |
| --- | --- |
| 프론트엔드 | React.js |
| 백엔드 | Python (FastAPI), PostgreSQL |
| AI 분석 | LightGBM, python-Levenshtein |
| HTML 분석 | requests + BeautifulSoup |
| 이메일 | Gmail SMTP |
| 확장 프로그램 | Chrome/Edge Extension (Manifest V3) |

<br>

### 실행 방법

- [백엔드 실행 가이드](./backend/README.md)
- [프론트엔드 실행 가이드](./frontend/README.md)

