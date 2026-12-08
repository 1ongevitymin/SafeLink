<h1><img src="frontend/src/assets/safelink-logo.png" alt="SafeLink" width="80" align="middle"> SafeLink</h1>

경기대학교 2026년도 1학기 AI컴퓨터공학부심화캡스톤디자인
<br>
URL과 페이지 내용을 분석해 위험도를 알려 주는 **AI 기반 피싱 사이트 탐지 서비스**입니다. 웹 서비스와 Chrome/Edge 확장 프로그램으로 구성됩니다.

## 1. 주요 기능

**URL 검사**
- 웹에서 URL을 입력해 검사 (비로그인 가능)
- 확장 프로그램이 방문 URL을 자동 검사하고, 위험 판정 시 차단 화면 표시
- 검사 결과의 AI 설명 리포트 조회와 메일 전송

**내 정보**
- 이메일 인증 회원가입, Google 로그인
- 검사 이력, 통계 대시보드
- 매일 통계 리포트 메일 발송

**커뮤니티와 관리**
- 의심 URL 신고, 허용/차단 목록 현황 조회
- 관리자: 사용자, 정책(허용/차단 목록), 신고, 검사 기록, 작업 로그 관리

## 2. 기술 스택

**Frontend**<br>
![React](https://img.shields.io/badge/React%2019-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)
![Tailwind CSS](https://img.shields.io/badge/Tailwind%20CSS-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)
![Chrome Extension](https://img.shields.io/badge/Manifest%20V3-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)

**Backend**<br>
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-D71F00?style=for-the-badge&logo=sqlalchemy&logoColor=white)

**AI / 분석**<br>
![LightGBM](https://img.shields.io/badge/LightGBM-2E7D32?style=for-the-badge)
![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)
![BeautifulSoup](https://img.shields.io/badge/BeautifulSoup-444444?style=for-the-badge)

**외부 서비스**<br>
![Safe Browsing](https://img.shields.io/badge/Google%20Safe%20Browsing-4285F4?style=for-the-badge&logo=google&logoColor=white)
![Groq](https://img.shields.io/badge/Groq-F55036?style=for-the-badge)
![Gmail SMTP](https://img.shields.io/badge/Gmail%20SMTP-EA4335?style=for-the-badge&logo=gmail&logoColor=white)

## 3. 시스템 아키텍처

<p align="center">
  <img src="docs/images/architecture.png" alt="SafeLink 시스템 아키텍처" width="100%">
</p>

| 구성 | 역할 |
| --- | --- |
| 웹 서비스 | URL 검사, 결과와 리포트, 대시보드, 관리자 화면 |
| 확장 프로그램 | 방문 URL 자동 검사와 차단 |
| FastAPI 서버 | 인증, 검사, 이력, 통계, 신고, 관리 API와 예약 작업 |
| 분석 엔진 | 허용/차단 목록, LightGBM 모델, 규칙, 유사 도메인, HTML 분석 |
| PostgreSQL | 사용자, 검사 결과, 정책, 신고, 조회 캐시 |

## 4. 실행 방법

순서대로 진행합니다.

1. [백엔드 실행 가이드](./backend/README.md): 데이터 준비, 모델 학습, 서버 실행
2. [프론트엔드 실행 가이드](./frontend/README.md): 웹과 확장 프로그램 실행

| 주소 | 내용 |
| --- | --- |
| http://localhost:5173 | 웹 서비스 |
| http://localhost:8001/docs | API 문서 |

## 5. 프로젝트 구조

```
SafeLink/
├── backend/
│   ├── backend/             # FastAPI 서버
│   │   ├── app/             #   routers, services, models, schemas, core, db
│   │   └── migrations/
│   ├── analysis/            # 피처 추가와 모델 분석 스크립트
│   ├── data/                # 학습 데이터 (Git 제외, 안내 문서만 포함)
│   ├── _archive/            # 사용하지 않는 이전 코드
│   └── *.py                 # 전처리, 학습, 점수 계산, 재학습
├── frontend/
│   ├── src/                 # React 웹
│   └── phishing-detector/   # Chrome/Edge 확장 프로그램
└── docs/images/             # 아키텍처 이미지
```

## 6. 판정 방식

1. URL을 정규화하고, 리다이렉트가 있으면 한 단계 따라갑니다.
2. 허용/차단 목록에 있으면 그 결과를 사용합니다.
3. 목록에 없으면 LightGBM 모델, 규칙, 유사 도메인 검사로 URL 점수를 계산하고 WHOIS, DNS, SSL, Google Safe Browsing 정보를 확인합니다.
4. 페이지 HTML을 규칙으로 분석합니다.

```
final_score = 100 − (url_score(0~60) + html_score(0~40))
```

| 점수 | 80 이상 | 50~79 | 20~49 | 20 미만 |
| :---: | :---: | :---: | :---: | :---: |
| 등급 | SAFE | CAUTION | WARNING | DANGER |

로그인 정보를 외부로 보내는 것으로 판단한 폼이 있으면 점수와 관계없이 DANGER입니다.

## 7. 데이터 출처

학습 데이터의 출처, 라이선스, 내려받는 방법은 [backend/data/README.md](./backend/data/README.md)에 있습니다.
