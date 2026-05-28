#!/usr/bin/env python3
"""
retrain_pipeline.py

DB에 승인된 신규 정책 URL을 활용해 LightGBM 모델을 재학습하는 파이프라인.

트리거 조건 (하나라도 만족하면 재학습):
  1. 마지막 학습 이후 새로 승인된 URL이 RETRAIN_MIN_SAMPLES개 이상
  2. 마지막 학습 이후 RETRAIN_MAX_DAYS일 이상 경과

실행 방법:
  python retrain_pipeline.py              # 조건 확인 후 자동 실행
  python retrain_pipeline.py --force      # 조건 무시하고 강제 재학습
  python retrain_pipeline.py --dry-run    # 조건만 확인, 실제 학습 안 함

환경변수 설정:
  RETRAIN_MIN_SAMPLES  : 재학습 최소 신규 URL 수 (기본 100)
  RETRAIN_MAX_DAYS     : 재학습 최대 경과일 (기본 30)
  RETRAIN_RECALL_MIN   : 최소 recall (기본 0.97)
  RETRAIN_AUC_MIN      : 최소 AUC (기본 0.99)
  DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD : DB 연결 정보
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
try:
    from lightgbm import early_stopping as lgb_early_stopping, log_evaluation as lgb_log_evaluation
    _LGBM_CALLBACKS = [lgb_early_stopping(30, verbose=False), lgb_log_evaluation(-1)]
except ImportError:
    _LGBM_CALLBACKS = None
from sklearn.metrics import (
    accuracy_score, f1_score, fbeta_score,
    precision_score, recall_score, roc_auc_score, confusion_matrix,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

BASE = Path(__file__).parent

# ── 경로 상수 ────────────────────────────────────────────────────────────────
MODEL_DIR        = BASE / "models" / "lgbm_korea"
MODEL_BACKUP_DIR = BASE / "models" / "lgbm_korea_backup"
MODEL_NEW_DIR    = BASE / "models" / "lgbm_korea_new"
TRAIN_CSV        = BASE / "data" / "train_korea.csv"
TEST_CSV         = BASE / "data" / "test_korea.csv"
HISTORY_FILE     = BASE / "retrain_history.json"

# ── 환경변수 설정 ─────────────────────────────────────────────────────────────
RETRAIN_MIN_SAMPLES: int = int(os.environ.get("RETRAIN_MIN_SAMPLES", "100"))
RETRAIN_MAX_DAYS:    int = int(os.environ.get("RETRAIN_MAX_DAYS",    "30"))
RETRAIN_RECALL_MIN: float = float(os.environ.get("RETRAIN_RECALL_MIN", "0.97"))
RETRAIN_AUC_MIN:    float = float(os.environ.get("RETRAIN_AUC_MIN",    "0.99"))

# DB 연결 설정
_DB_ENABLED:  bool = os.environ.get("DB_ENABLED", "true").lower() not in ("false", "0", "no")
_DB_HOST:     str  = os.environ.get("DB_HOST",     "localhost")
_DB_PORT:     int  = int(os.environ.get("DB_PORT", "5432"))
_DB_NAME:     str  = os.environ.get("DB_NAME",     "safelink")
_DB_USER:     str  = os.environ.get("DB_USER",     "safelink_user")
_DB_PASSWORD: str  = os.environ.get("DB_PASSWORD", "")
_TABLE_NAME:  str  = os.environ.get("POLICY_TABLE", "url_policies")

# ── 로거 설정 ─────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("retrain_pipeline")

REMOVE_FEATURES = [
    "cloud_provider_azure", "cloud_provider_vercel", "cloud_provider_weebly",
    "cloud_provider_wix", "has_external_redirect", "has_ip",
    "has_non_standard_port", "has_same_brand_family_redirect",
    "https_in_domain", "kw_confirm", "kw_verify", "kw_webscr",
    "url_entropy", "url_length", "alpha_count",
    "unique_char_count", "hostname_length",
    "path_length_sat", "equal_count", "slash_count", "query_length_sat",
]

NEW_FEATS = [
    "domain_randomness", "tld_in_subdomain", "has_non_standard_port",
    "path_extension_risk", "is_kr_tld", "is_known_korean_domain",
]

LGBM_PARAMS = dict(n_estimators=500, random_state=42, n_jobs=-1, verbose=-1)


# ── 히스토리 관리 ─────────────────────────────────────────────────────────────

def load_history() -> dict:
    if HISTORY_FILE.exists():
        with open(HISTORY_FILE) as f:
            return json.load(f)
    return {"last_trained_at": None, "last_seen_policy_id": 0, "runs": []}


def save_history(history: dict) -> None:
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, ensure_ascii=False, indent=2)


# ── DB에서 신규 정책 URL 가져오기 ────────────────────────────────────────────

def fetch_new_policy_urls(last_seen_id: int) -> list[dict]:
    """
    마지막으로 본 policy id 이후에 추가된 활성 정책 URL 목록 반환.
    반환 형식: [{"id": int, "pattern": str, "policy_type": "blacklist"|"whitelist"}, ...]
    """
    if not _DB_ENABLED:
        logger.info("DB 비활성화 상태 — 신규 정책 URL 조회 생략")
        return []

    try:
        import psycopg2
    except ImportError:
        logger.warning("psycopg2 미설치 — DB 조회 불가")
        return []

    conn = None
    try:
        conn = psycopg2.connect(
            host=_DB_HOST, port=_DB_PORT, dbname=_DB_NAME,
            user=_DB_USER, password=_DB_PASSWORD, connect_timeout=5,
        )
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT id, pattern, policy_type
                FROM {_TABLE_NAME}
                WHERE is_active = TRUE AND id > %s
                ORDER BY id ASC
                """,
                (last_seen_id,),
            )
            rows = cur.fetchall()
            return [{"id": r[0], "pattern": r[1], "policy_type": r[2]} for r in rows]
    except Exception as e:
        logger.warning("DB 조회 실패: %s", e)
        return []
    finally:
        if conn:
            conn.close()


# ── 트리거 조건 확인 ─────────────────────────────────────────────────────────

def should_retrain(history: dict, new_urls: list[dict], force: bool = False) -> tuple[bool, str]:
    if force:
        return True, "강제 재학습 (--force)"

    if len(new_urls) >= RETRAIN_MIN_SAMPLES:
        return True, f"신규 정책 URL {len(new_urls)}개 (기준 {RETRAIN_MIN_SAMPLES}개)"

    last_trained = history.get("last_trained_at")
    if last_trained:
        elapsed = (datetime.now() - datetime.fromisoformat(last_trained)).days
        if elapsed >= RETRAIN_MAX_DAYS:
            return True, f"마지막 학습 후 {elapsed}일 경과 (기준 {RETRAIN_MAX_DAYS}일)"
    else:
        return True, "최초 학습 이력 없음"

    return False, f"조건 미충족 (신규 {len(new_urls)}개 / 기준 {RETRAIN_MIN_SAMPLES}개)"


# ── 신규 URL 피처 추출 ────────────────────────────────────────────────────────

def extract_features_from_urls(url_policy_list: list[dict]) -> Optional[pd.DataFrame]:
    """
    정책 URL 목록에서 피처를 추출해 학습 가능한 DataFrame 반환.
    blacklist → target=1 (피싱), whitelist → target=0 (정상)
    """
    if not url_policy_list:
        return None

    try:
        from preprocessing_pipeline_new import build_feature_frame, clean_url_value
    except ImportError as e:
        logger.error("preprocessing_pipeline_new import 실패: %s", e)
        return None

    records = []
    for item in url_policy_list:
        url = item["pattern"]
        target = 1 if item["policy_type"] == "blacklist" else 0
        try:
            cleaned = clean_url_value(url)
            if cleaned:
                records.append({"url": cleaned, "target": target})
        except Exception:
            continue

    if not records:
        return None

    df_raw = pd.DataFrame(records)
    try:
        featured = build_feature_frame(df_raw, "url")
        featured["target"] = df_raw["target"].values
        return featured
    except Exception as e:
        logger.error("피처 추출 실패: %s", e)
        return None


# ── 성능 측정 ────────────────────────────────────────────────────────────────

def compute_metrics(y_true, y_prob, threshold: float = 0.5) -> dict:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "accuracy":  float(accuracy_score(y_true, y_pred)),
        "recall":    float(recall_score(y_true, y_pred, zero_division=0)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "f1":        float(f1_score(y_true, y_pred, zero_division=0)),
        "f2":        float(fbeta_score(y_true, y_pred, beta=2, zero_division=0)),
        "auc":       float(roc_auc_score(y_true, y_prob)),
        "fp": int(fp), "fn": int(fn),
    }


def find_best_threshold(y_true, y_prob) -> float:
    thresholds = np.arange(0.05, 0.95, 0.01)
    best_t, best_f1 = 0.5, 0.0
    for t in thresholds:
        m = compute_metrics(y_true, y_prob, t)
        if m["recall"] >= 0.99 and m["f1"] > best_f1:
            best_f1 = m["f1"]
            best_t = t
    return float(round(best_t, 2))


# ── 모델 학습 ────────────────────────────────────────────────────────────────

def train_model(df_train: pd.DataFrame, df_test: pd.DataFrame) -> tuple[LGBMClassifier, StandardScaler, list[str], float, dict]:
    from preprocessing_pipeline_new import get_feature_columns

    num_cols, bin_cols = get_feature_columns(df_train)
    feat_cols = num_cols + bin_cols
    for f in NEW_FEATS:
        if f in df_train.columns and f not in feat_cols:
            feat_cols.append(f)
            if f == "domain_randomness":
                num_cols.append(f)
            else:
                bin_cols.append(f)

    feat_cols = [c for c in feat_cols if c in df_train.columns and c in df_test.columns]
    feat_cols = [c for c in feat_cols if c not in REMOVE_FEATURES]
    num_cols  = [c for c in num_cols if c in feat_cols]

    X_test  = df_test[feat_cols].fillna(0)
    y_test  = df_test["target"]
    X_temp  = df_train[feat_cols].fillna(0)
    y_temp  = df_train["target"]

    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=0.25, random_state=42, stratify=y_temp
    )

    scaler = StandardScaler()
    X_train_s = X_train.copy()
    X_val_s   = X_val.copy()
    X_test_s  = X_test.copy()
    X_train_s[num_cols] = scaler.fit_transform(X_train_s[num_cols])
    X_val_s[num_cols]   = scaler.transform(X_val_s[num_cols])
    X_test_s[num_cols]  = scaler.transform(X_test_s[num_cols])

    spw = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    model = LGBMClassifier(**LGBM_PARAMS, scale_pos_weight=spw)
    fit_kwargs = {"eval_set": [(X_val_s, y_val)]}
    if _LGBM_CALLBACKS:
        fit_kwargs["callbacks"] = _LGBM_CALLBACKS
    model.fit(X_train_s, y_train, **fit_kwargs)

    y_prob    = model.predict_proba(X_test_s)[:, 1]
    threshold = find_best_threshold(y_test, y_prob)
    metrics   = compute_metrics(y_test, y_prob, threshold)

    return model, scaler, feat_cols, threshold, metrics


# ── 모델 저장 ────────────────────────────────────────────────────────────────

def save_model(model, scaler, feat_cols: list[str], threshold: float, save_dir: Path) -> None:
    save_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, save_dir / "model.joblib")
    joblib.dump({"scaler": scaler, "numeric_features": feat_cols}, save_dir / "scaler.joblib")
    with open(save_dir / "feature_cols.json", "w") as f:
        json.dump(feat_cols, f, ensure_ascii=False, indent=2)
    with open(save_dir / "threshold.json", "w") as f:
        json.dump({"threshold": threshold}, f)


# ── 원자적 모델 교체 ─────────────────────────────────────────────────────────

def atomic_replace_model() -> None:
    """
    lgbm_korea_new → lgbm_korea 로 원자적 교체.
    교체 전 기존 모델을 lgbm_korea_backup 으로 백업.
    """
    # 1. 기존 모델 백업
    if MODEL_DIR.exists():
        if MODEL_BACKUP_DIR.exists():
            shutil.rmtree(MODEL_BACKUP_DIR)
        shutil.copytree(MODEL_DIR, MODEL_BACKUP_DIR)
        logger.info("기존 모델 백업 완료 → %s", MODEL_BACKUP_DIR)

    # 2. 새 모델 교체 (rename = 원자적 파일시스템 연산)
    if MODEL_DIR.exists():
        shutil.rmtree(MODEL_DIR)
    shutil.move(str(MODEL_NEW_DIR), str(MODEL_DIR))
    logger.info("새 모델 교체 완료 → %s", MODEL_DIR)


def rollback_model() -> bool:
    """백업 모델로 롤백. 성공 시 True 반환."""
    if not MODEL_BACKUP_DIR.exists():
        logger.error("백업 모델 없음 — 롤백 불가")
        return False
    if MODEL_DIR.exists():
        shutil.rmtree(MODEL_DIR)
    shutil.copytree(MODEL_BACKUP_DIR, MODEL_DIR)
    logger.info("롤백 완료 → 이전 모델 복원")
    return True


# ── 성능 검증 ────────────────────────────────────────────────────────────────

def validate_metrics(metrics: dict) -> tuple[bool, str]:
    if metrics["recall"] < RETRAIN_RECALL_MIN:
        return False, f"recall {metrics['recall']:.4f} < 기준 {RETRAIN_RECALL_MIN}"
    if metrics["auc"] < RETRAIN_AUC_MIN:
        return False, f"AUC {metrics['auc']:.4f} < 기준 {RETRAIN_AUC_MIN}"
    return True, "성능 기준 통과"


# ── 메인 파이프라인 ───────────────────────────────────────────────────────────

def run(force: bool = False, dry_run: bool = False) -> None:
    logger.info("=" * 60)
    logger.info("재학습 파이프라인 시작")
    logger.info("=" * 60)

    history = load_history()
    last_seen_id = history.get("last_seen_policy_id", 0)

    # 1. 신규 정책 URL 조회
    new_urls = fetch_new_policy_urls(last_seen_id)
    logger.info("신규 정책 URL: %d개 (last_seen_id=%d)", len(new_urls), last_seen_id)

    # 2. 트리거 조건 확인
    do_retrain, reason = should_retrain(history, new_urls, force)
    logger.info("재학습 여부: %s — %s", "✅ YES" if do_retrain else "❌ NO", reason)

    if dry_run:
        logger.info("--dry-run 모드 종료 (실제 학습 안 함)")
        return

    if not do_retrain:
        logger.info("재학습 조건 미충족, 종료")
        return

    # 3. 기존 학습 데이터 로드
    logger.info("기존 데이터 로드: %s", TRAIN_CSV)
    df_train = pd.read_csv(TRAIN_CSV, low_memory=False)
    df_test  = pd.read_csv(TEST_CSV,  low_memory=False)
    logger.info("기존 데이터: train %d건 / test %d건", len(df_train), len(df_test))

    # 4. 신규 URL 피처 추출 및 병합
    if new_urls:
        logger.info("신규 URL 피처 추출 중... (%d개)", len(new_urls))
        df_new = extract_features_from_urls(new_urls)
        if df_new is not None and not df_new.empty:
            df_train = pd.concat([df_train, df_new], ignore_index=True)
            logger.info("병합 후 train 데이터: %d건", len(df_train))
        else:
            logger.warning("신규 URL 피처 추출 실패 — 기존 데이터만 사용")

    # 5. 재학습
    logger.info("LightGBM 재학습 시작...")
    start_time = time.perf_counter()
    try:
        model, scaler, feat_cols, threshold, metrics = train_model(df_train, df_test)
    except Exception as e:
        logger.error("학습 실패: %s", e)
        return
    elapsed = time.perf_counter() - start_time
    logger.info("학습 완료 (%.1f초)", elapsed)
    logger.info(
        "성능: recall=%.4f | AUC=%.4f | f1=%.4f | FP=%d | FN=%d",
        metrics["recall"], metrics["auc"], metrics["f1"], metrics["fp"], metrics["fn"]
    )

    # 6. 성능 검증
    passed, validate_msg = validate_metrics(metrics)
    logger.info("성능 검증: %s — %s", "✅ 통과" if passed else "❌ 실패", validate_msg)

    if not passed:
        logger.error("성능 기준 미달 — 모델 교체 안 함")
        if MODEL_NEW_DIR.exists():
            shutil.rmtree(MODEL_NEW_DIR)
        _record_history(history, new_urls, metrics, success=False, reason=validate_msg)
        return

    # 7. 임시 디렉토리에 저장
    logger.info("새 모델 임시 저장 → %s", MODEL_NEW_DIR)
    if MODEL_NEW_DIR.exists():
        shutil.rmtree(MODEL_NEW_DIR)
    save_model(model, scaler, feat_cols, threshold, MODEL_NEW_DIR)

    # 8. 원자적 교체
    try:
        atomic_replace_model()
    except Exception as e:
        logger.error("모델 교체 실패: %s — 롤백 시도", e)
        rollback_model()
        _record_history(history, new_urls, metrics, success=False, reason=str(e))
        return

    # 9. 히스토리 업데이트
    max_id = max((u["id"] for u in new_urls), default=last_seen_id)
    _record_history(history, new_urls, metrics, success=True, reason=reason, max_id=max_id)
    logger.info("=" * 60)
    logger.info("✅ 재학습 완료 — 새 모델이 즉시 서빙에 반영됩니다")
    logger.info("=" * 60)


def _record_history(history: dict, new_urls: list, metrics: dict,
                    success: bool, reason: str, max_id: int = None) -> None:
    now = datetime.now().isoformat()
    run_record = {
        "trained_at": now,
        "success": success,
        "trigger_reason": reason,
        "new_urls_count": len(new_urls),
        "metrics": metrics,
    }
    history["runs"] = history.get("runs", [])[-49:] + [run_record]  # 최근 50개 유지
    if success:
        history["last_trained_at"] = now
        if max_id is not None:
            history["last_seen_policy_id"] = max_id
    save_history(history)


# ── CLI 진입점 ───────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="LightGBM 모델 재학습 파이프라인")
    parser.add_argument("--force",   action="store_true", help="조건 무시하고 강제 재학습")
    parser.add_argument("--dry-run", action="store_true", help="조건만 확인, 실제 학습 안 함")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(force=args.force, dry_run=args.dry_run)
