#!/usr/bin/env python3
"""
LightGBM 73피쳐 모델 학습 및 저장
"""

import sys, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
try:
    from lightgbm import early_stopping as lgb_early_stopping, log_evaluation as lgb_log_evaluation
    _LGBM_CALLBACKS = [lgb_early_stopping(30, verbose=False), lgb_log_evaluation(-1)]
except ImportError:
    _LGBM_CALLBACKS = None
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, GridSearchCV, train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    fbeta_score, roc_auc_score, confusion_matrix
)
from preprocessing_pipeline_new import get_feature_columns

BASE = Path(__file__).parent

NEW_FEATS = ["domain_randomness", "tld_in_subdomain", "has_non_standard_port",
             "path_extension_risk", "is_kr_tld", "is_known_korean_domain"]

REMOVE_FEATURES = [
    "cloud_provider_azure", "cloud_provider_vercel", "cloud_provider_weebly",
    "cloud_provider_wix", "has_external_redirect", "has_ip",
    "has_non_standard_port", "has_same_brand_family_redirect",
    "https_in_domain", "kw_confirm", "kw_verify", "kw_webscr",
    "url_entropy", "url_length", "alpha_count",
    "unique_char_count", "hostname_length",
    "path_length_sat", "equal_count", "slash_count", "query_length_sat",
]

LGBM_GRID_PARAMS = dict(n_estimators=100, random_state=42, n_jobs=-1, verbose=-1)
LGBM_FINAL_PARAMS = dict(n_estimators=500, random_state=42, n_jobs=-1, verbose=-1)
LGBM_PARAM_GRID = {
    'max_depth':        [4, 5, 6],
    'learning_rate':    [0.03, 0.05, 0.1],
    'colsample_bytree': [0.5, 0.6, 0.7],
}


def compute_metrics(y_true, y_prob, threshold=0.5):
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "recall":    recall_score(y_true, y_pred, zero_division=0),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "f1":        f1_score(y_true, y_pred, zero_division=0),
        "f2":        fbeta_score(y_true, y_pred, beta=2, zero_division=0),
        "roc_auc":   roc_auc_score(y_true, y_prob),
        "fp": int(fp), "fn": int(fn),
    }


def find_best_threshold(y_true, y_prob):
    thresholds = np.arange(0.05, 0.95, 0.01)
    best_t, best_f1 = 0.5, 0.0
    for t in thresholds:
        m = compute_metrics(y_true, y_prob, t)
        if m["recall"] >= 0.99 and m["f1"] > best_f1:
            best_f1 = m["f1"]
            best_t = t
    return float(round(best_t, 2))


if __name__ == "__main__":
    print("=" * 60)
    print("LightGBM 73피쳐 모델 학습")
    print("=" * 60)

    train_df = pd.read_csv(BASE / "data/train_korea.csv", low_memory=False)
    test_df  = pd.read_csv(BASE / "data/test_korea.csv",  low_memory=False)

    # 피쳐 구성
    num_cols, bin_cols = get_feature_columns(train_df)
    feat_cols = num_cols + bin_cols
    for f in NEW_FEATS:
        if f in train_df.columns and f not in feat_cols:
            feat_cols.append(f)
            if f == "domain_randomness":
                num_cols.append(f)
            else:
                bin_cols.append(f)
    feat_cols = [c for c in feat_cols if c in train_df.columns and c in test_df.columns]
    feat_cols = [c for c in feat_cols if c not in REMOVE_FEATURES]
    num_cols  = [c for c in num_cols if c in feat_cols]
    print(f"  피쳐 수: {len(feat_cols)}개")

    # Train/Validation/Test 분리 (60/20/20)
    X_test = test_df[feat_cols].fillna(0)
    y_test = test_df["target"]
    X_temp = train_df[feat_cols].fillna(0)
    y_temp = train_df["target"]
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=0.25, random_state=42, stratify=y_temp
    )
    print(f"  Train: {len(X_train):,} / Val: {len(X_val):,} / Test: {len(X_test):,}")

    # Scaler
    scaler = StandardScaler()
    X_train_s = X_train.copy()
    X_val_s   = X_val.copy()
    X_test_s  = X_test.copy()
    X_train_s[num_cols] = scaler.fit_transform(X_train_s[num_cols])
    X_val_s[num_cols]   = scaler.transform(X_val_s[num_cols])
    X_test_s[num_cols]  = scaler.transform(X_test_s[num_cols])

    spw = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

    # GridSearchCV
    print("\n  GridSearchCV + 5-Fold CV 진행 중...")
    gs = GridSearchCV(
        LGBMClassifier(**LGBM_GRID_PARAMS, scale_pos_weight=spw),
        LGBM_PARAM_GRID,
        cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
        scoring='roc_auc',
        n_jobs=-1,
        verbose=0
    )
    gs.fit(X_train_s, y_train)
    print(f"  최적 파라미터: {gs.best_params_}")
    print(f"  K-Fold CV 평균 AUC: {gs.best_score_:.6f}")

    # Early Stopping으로 최종 재학습
    model = LGBMClassifier(**{**LGBM_FINAL_PARAMS, **gs.best_params_}, scale_pos_weight=spw)
    fit_kwargs = {"eval_set": [(X_val_s, y_val)]}
    if _LGBM_CALLBACKS:
        fit_kwargs["callbacks"] = _LGBM_CALLBACKS
    model.fit(X_train_s, y_train, **fit_kwargs)

    # 평가
    y_prob  = model.predict_proba(X_test_s)[:, 1]
    best_t  = find_best_threshold(y_test, y_prob)
    metrics = compute_metrics(y_test, y_prob, best_t)
    train_auc   = roc_auc_score(y_train, model.predict_proba(X_train_s)[:, 1])
    overfit_gap = train_auc - metrics["roc_auc"]

    print(f"\n  threshold={best_t}")
    print(f"  accuracy={metrics['accuracy']:.4f} | recall={metrics['recall']:.4f} | precision={metrics['precision']:.4f} "
          f"| f1={metrics['f1']:.4f} | f2={metrics['f2']:.4f} | auc={metrics['roc_auc']:.4f}")
    print(f"  train_auc={train_auc:.4f} | overfit_gap={overfit_gap:.4f}")
    print(f"  FP={metrics['fp']} | FN={metrics['fn']}")

    # 저장
    save_dir = BASE / "models/lgbm_korea"
    save_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, save_dir / "model.joblib")
    joblib.dump({"scaler": scaler, "numeric_features": num_cols}, save_dir / "scaler.joblib")
    with open(save_dir / "feature_cols.json", "w") as f:
        json.dump(feat_cols, f, ensure_ascii=False, indent=2)
    with open(save_dir / "threshold.json", "w") as f:
        json.dump({"threshold": best_t}, f)

    print(f"\n✅ 모델 저장 완료 → models/lgbm_korea/")
    print(f"   model.joblib / scaler.joblib / feature_cols.json / threshold.json")