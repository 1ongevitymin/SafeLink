# SafeLink AI 연동 수정 요청 README


## 1. 목적
=======
이 문서는 SafeLink 프로젝트의 AI(URL 피싱 탐지) 파이프라인을 설명합니다.  
백엔드와의 연동 구조, 현재 구현 상태, 추후 백엔드 팀이 구현해야 할 항목을 함께 정리합니다.

---

## ⚠️ 백엔드 팀에게 (추후 구현 필요 사항)

AI 자동 재학습 파이프라인(`retrain_pipeline.py`)이 구현되어 있습니다.  
이 파이프라인이 **자동으로 실행되려면 백엔드 스케줄러에 job 등록이 필요**합니다.

### 요청 사항: `backend/app/core/scheduler.py`에 재학습 job 추가

```python
import subprocess
from apscheduler.triggers.cron import CronTrigger

def trigger_retrain():
    """매일 새벽 3시에 재학습 조건 체크 및 자동 재학습 실행"""
    try:
        result = subprocess.run(
            ["python", "retrain_pipeline.py"],
            cwd="/path/to/SafeLink",   # ← 실제 AI 코드 경로로 변경 필요
            capture_output=True,
            text=True,
        )
        print("[Retrain] stdout:", result.stdout)
        if result.returncode != 0:
            print("[Retrain] 오류:", result.stderr)
    except Exception as e:
        print(f"[Retrain] 실행 실패: {e}")

# start_scheduler() 함수 안에 아래 job 추가
scheduler.add_job(
    trigger_retrain,
    CronTrigger(hour=3, minute=0),   # 매일 새벽 3시 실행
    id="daily_retrain_check_job",
    replace_existing=True,
)
```

### 재학습 트리거 조건 (retrain_pipeline.py 내부에서 자동 판단)
- 조건 1: 마지막 학습 이후 새로 승인된 정책 URL이 **N개 이상** (기본 100개, 환경변수 `RETRAIN_MIN_SAMPLES`로 조절)
- 조건 2: 마지막 학습 이후 **M일 이상** 경과 (기본 30일, 환경변수 `RETRAIN_MAX_DAYS`로 조절)
- 조건 3: 어드민 수동 강제 실행 (`python retrain_pipeline.py --force`)

### 재학습 시 모델 교체 방식 (자동)
```
재학습 완료 → 성능 검증 (recall ≥ 0.97, AUC ≥ 0.99)
  → 통과: models/lgbm_korea_backup/ 백업 후 models/lgbm_korea/ 자동 교체
  → 실패: 기존 모델 유지 (롤백), retrain_history.json에 실패 기록
```
백엔드 재시작 없이 다음 요청부터 새 모델이 자동 반영됩니다.

---


SafeLink의 URL 검사 구조를 **정책 판단을 AI 파이프라인 내부에서 수행하는 방식**으로 정리하고자 합니다.

즉, 운영 시 URL 검사 흐름은 아래와 같습니다.

1. 백엔드가 URL 검사 요청 수신
2. 백엔드는 AI 파이프라인 호출
3. AI 파이프라인 내부에서 DB 정책 조회
4. 정책 매칭 시 즉시 정책 결과 반환
5. 정책 미매칭 시 기존 모델 분석 수행
6. 백엔드는 WHOIS / Google Safe Browsing 결과 병합 후 최종 저장

---

## 2. 최종 목표 구조

### 백엔드 역할


- AI 파이프라인 호출
- WHOIS 조회
- Google Safe Browsing 조회
- 최종 결과 DB 저장
=======
| 파일 | 역할 |
|---|---|
| build_binary_dataset_new.py | 데이터셋 생성 |
| preprocessing_pipeline_new.py | 전처리/피처 추출 |
| **train_lgbm.py** | **LightGBM 모델 학습 (현재 운영 모델)** |
| train_xgboost.py | XGBoost 모델 학습 (비교용) |
| test_url_suite_new.py | 모델 평가(테스트 스위트) |
| predict_url.py | 단건/배치 예측 진입점 (CSV 리스트 로직 제거, DB 정책으로 통합) |
| **policy_provider.py** | **백엔드 DB 화이트/블랙리스트 조회 (TTL 캐시 30초)** |
| url_risk_rules.py | URL 규칙 보정 (신뢰 호스트, 브랜드 사칭 탐지) |
| domain_similarity.py | Levenshtein 유사 도메인 탐지 |
| safety_score.py | Safety Score 산출 + 전체 파이프라인 통합 (run_full_pipeline) |
| **retrain_pipeline.py** | **자동 재학습 파이프라인 (조건 체크 / 재학습 / 교체 / 롤백)** |
| make_lists.py | 화이트/블랙리스트 CSV 생성 (개발/테스트용) |
| quick_check.py | URL 즉시 검사기 (대화형) |
| data/eval_urls_new.csv | 평가셋 |
| retrain_history.json | 재학습 이력 (자동 생성) |


### AI 역할

- DB 기반 정책 조회
- 정책 매칭 시 즉시 반환
- 정책 미매칭 시 모델 기반 분석 수행

---

## 3. 현재 백엔드 상태

백엔드에서는 기존의 정책 선조회 로직을 제거한 상태입니다.

즉, 더 이상 백엔드에서 다음 로직을 수행하지 않습니다.
=======
```
[학습]
원천 데이터 로드 (data/sources/*)
    ↓
정상/피싱 URL 샘플 구성 및 hard sample 반영
    ↓
URL feature 추출 (96개) → 저성능 피처 21개 제거 → 75개 사용
    ↓
train_korea.csv / test_korea.csv 생성
    ↓
LightGBM 학습 (GridSearchCV + EarlyStopping) → models/lgbm_korea/ 저장

[추론 - 백엔드에서 run_full_pipeline() 호출]
0단계: DB 정책 조회 (policy_provider) — 백엔드 DB 화이트/블랙리스트
    ↓ (미매칭 시)
1단계: 한국 공식 suffix 확인 (go.kr / or.kr / ac.kr / re.kr) — 즉시 정상 판정
    ↓ (미매칭 시)
2단계: LightGBM 모델 예측 → 피싱 확률 산출
    ↓
3단계: 규칙 보정 (url_risk_rules) — 신뢰 호스트 / 브랜드 사칭 탐지
    ↓
4단계: 유사 도메인 탐지 (domain_similarity) — Levenshtein 유사도
    ↓
5단계: Safety Score 산출 (0~100점) → url_score 변환 → 백엔드 반환

[자동 재학습 - retrain_pipeline.py]
백엔드 스케줄러가 매일 실행 → 조건 체크 → 재학습 → 성능 검증 → 모델 교체
```

```python
match_policy(db, url)
whitelist / blacklist 즉시 반환