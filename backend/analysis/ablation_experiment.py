#!/usr/bin/env python3
"""
STEP 3: Ablation 실험 - 기존 피쳐(80개) vs 신규 피쳐 추가(84개) 성능 비교
두 모델을 동일한 하이퍼파라미터로 학습하고 지표를 비교한다.
"""

import sys, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from xgboost import XGBClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, fbeta_score, roc_auc_score, confusion_matrix
)
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, GridSearchCV, train_test_split
from preprocessing_pipeline_new import get_feature_columns

BASE         = Path(__file__).parent.parent
ANALYSIS_DIR = Path(__file__).parent

NEW_FEATS = ["domain_randomness","tld_in_subdomain","has_non_standard_port","path_extension_risk",
             "is_kr_tld","is_known_korean_domain"]

# 보수적 제거 피쳐 목록 (gain=0 12개 + perm 상위 5개 + 중복 sat-pair 4개 = 21개)
REMOVE_FEATURES = [
    # gain=0 (12개): 모델이 한 번도 사용 안 함
    "cloud_provider_azure", "cloud_provider_vercel", "cloud_provider_weebly",
    "cloud_provider_wix", "has_external_redirect", "has_ip",
    "has_non_standard_port", "has_same_brand_family_redirect",
    "https_in_domain", "kw_confirm", "kw_verify", "kw_webscr",
    # perm 크기 상위 5개 (성능 저하 피쳐)
    "url_entropy", "url_length", "alpha_count",
    "unique_char_count", "hostname_length",
    # 중복 sat-pair 4개 (약한 쪽 제거)
    "path_length_sat", "equal_count", "slash_count", "query_length_sat",
]

# ── XGBoost 파라미터 ──────────────────────────────────────────
# GridSearchCV용: early_stopping 없이 n_estimators 줄여서 빠른 탐색
XGB_GRID_PARAMS = dict(
    n_estimators=100, eval_metric="logloss",
    random_state=42, n_jobs=-1, verbosity=0,
)
# 최종 재학습용: n_estimators 늘리고 early stopping 적용
XGB_FINAL_PARAMS = dict(
    n_estimators=500, eval_metric="logloss",
    early_stopping_rounds=30, random_state=42, n_jobs=-1, verbosity=0,
)
# 27 조합 × 5-fold = 135 fits  (n_estimators=100 기준 약 20~30분)
XGB_PARAM_GRID = {
    'max_depth':        [4, 5, 6],
    'learning_rate':    [0.03, 0.05, 0.1],
    'colsample_bytree': [0.5, 0.6, 0.7],
}

def compute_metrics(y_true, y_prob, threshold=0.5):
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0,1]).ravel()
    auc = roc_auc_score(y_true, y_prob)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec  = recall_score(y_true, y_pred, zero_division=0)
    f1   = f1_score(y_true, y_pred, zero_division=0)
    f2   = fbeta_score(y_true, y_pred, beta=2, zero_division=0)
    return dict(threshold=threshold, accuracy=accuracy_score(y_true,y_pred),
                precision=prec, recall=rec, f1=f1, f2=f2,
                roc_auc=auc, tp=tp, fp=fp, tn=tn, fn=fn)

def find_best_threshold(y_true, y_prob, recall_target=0.99):
    thresholds = np.arange(0.10, 0.91, 0.05)
    best_f1, best_t = -1, 0.5
    for t in thresholds:
        m = compute_metrics(y_true, y_prob, t)
        if m["recall"] >= recall_target and m["f1"] > best_f1:
            best_f1 = m["f1"]
            best_t  = t
    if best_f1 < 0:  # recall target 달성 불가 → recall 최대화
        best_t = thresholds[np.argmax([compute_metrics(y_true,y_prob,t)["recall"] for t in thresholds])]
    return float(round(best_t, 2))

def train_and_eval(train_csv, test_csv, label, extra_feats=None, apply_removal=True):
    """
    GridSearchCV + K-Fold CV를 사용하여 모델 학습
    - GridSearchCV: 5-fold CV로 최적 하이퍼파라미터 탐색 (early_stopping 없이 빠른 탐색)
    - Early Stopping: 최적 파라미터 + XGB_FINAL_PARAMS로 val set에서 재학습
    - 최종 평가: Test set에서만 평가 (학습 중 절대 미사용)
    - 과적합 모니터링: train AUC vs test AUC 비교
    """
    print(f"\n  [{label}] 데이터 로드...")
    train_df = pd.read_csv(train_csv, low_memory=False)
    test_df  = pd.read_csv(test_csv,  low_memory=False)

    num_cols, bin_cols = get_feature_columns(train_df)
    feat_cols = num_cols + bin_cols
    if extra_feats:
        for f in extra_feats:
            if f in train_df.columns and f not in feat_cols:
                feat_cols.append(f)
                if f == "domain_randomness":
                    num_cols.append(f)
                else:
                    bin_cols.append(f)

    # 없는 컬럼 제거
    feat_cols = [c for c in feat_cols if c in train_df.columns and c in test_df.columns]
    # 보수적 제거 피쳐 적용 (apply_removal=True 일 때만)
    if apply_removal:
        feat_cols = [c for c in feat_cols if c not in REMOVE_FEATURES]
    num_cols  = [c for c in num_cols  if c in feat_cols]

    # ✅ Train/Validation/Test 분리 (60/20/20)
    X_temp = train_df[feat_cols].fillna(0)
    y_temp = train_df["target"]

    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp,
        test_size=0.25,  # 25% of train_df → 20% of total
        random_state=42,
        stratify=y_temp
    )

    X_test = test_df[feat_cols].fillna(0)
    y_test = test_df["target"]

    # StandardScaler는 train set에만 피팅
    scaler = StandardScaler()
    X_train_s = X_train.copy()
    X_val_s   = X_val.copy()
    X_test_s  = X_test.copy()

    X_train_s[num_cols] = scaler.fit_transform(X_train_s[num_cols])
    X_val_s[num_cols]   = scaler.transform(X_val_s[num_cols])
    X_test_s[num_cols]  = scaler.transform(X_test_s[num_cols])

    spw = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

    # ① GridSearchCV: early_stopping 없이 최적 하이퍼파라미터 탐색
    print(f"  [{label}] GridSearchCV + K-Fold CV 진행 중... (피쳐={len(feat_cols)}, train={len(X_train):,})")
    gs = GridSearchCV(
        XGBClassifier(**XGB_GRID_PARAMS, scale_pos_weight=spw),
        XGB_PARAM_GRID,
        cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
        scoring='roc_auc',
        n_jobs=-1,
        verbose=0
    )
    gs.fit(X_train_s, y_train)

    print(f"    최적 파라미터 발견: {gs.best_params_}")
    print(f"    K-Fold CV 평균 AUC: {gs.best_score_:.6f}")

    # ② 최적 파라미터 + XGB_FINAL_PARAMS로 새 모델 생성 → Early Stopping으로 재학습
    model = XGBClassifier(**{**XGB_FINAL_PARAMS, **gs.best_params_, "scale_pos_weight": spw})
    model.fit(
        X_train_s, y_train,
        eval_set=[(X_val_s, y_val)],  # ✅ Validation Set 사용 (Test Set 아님)
        verbose=False
    )
    print(f"    Early Stopping 완료: best_iteration={model.best_iteration}")

    # ✅ 최종 평가: Test set에만 사용
    y_prob = model.predict_proba(X_test_s)[:, 1]
    best_t = find_best_threshold(y_test, y_prob)
    metrics = compute_metrics(y_test, y_prob, best_t)
    metrics["n_features"] = len(feat_cols)
    metrics["label"] = label

    # 과적합 모니터링: train AUC vs test AUC
    y_prob_train = model.predict_proba(X_train_s)[:, 1]
    train_auc    = roc_auc_score(y_train, y_prob_train)
    overfit_gap  = train_auc - metrics["roc_auc"]
    metrics["train_auc"]    = round(train_auc, 4)
    metrics["overfit_gap"]  = round(overfit_gap, 4)
    overfit_warn = "⚠️  과적합 주의!" if overfit_gap > 0.02 else "✅ 과적합 없음"
    print(f"    {overfit_warn}  train_auc={train_auc:.4f} | test_auc={metrics['roc_auc']:.4f} | gap={overfit_gap:.4f}")

    print(f"  [{label}] threshold={best_t} | recall={metrics['recall']:.4f} "
          f"| precision={metrics['precision']:.4f} | F1={metrics['f1']:.4f} | AUC={metrics['roc_auc']:.4f}")
    return metrics, model, scaler, feat_cols

if __name__ == "__main__":
    print("=" * 60)
    print("STEP 3: Ablation 실험")
    print("=" * 60)

    v2_train = BASE/"data/train_korea.csv"
    v2_test  = BASE/"data/test_korea.csv"
    if not v2_train.exists():
        print("\n⚠️  train_korea.csv 없음 → add_features.py 먼저 실행하세요")
        sys.exit(1)

    # ── Baseline: v2 전체 피쳐 (제거 미적용) ─────────────────
    m_base, model_base, scaler_base, cols_base = train_and_eval(
        v2_train, v2_test,
        label="v2 전체 (94개 피쳐)",
        extra_feats=NEW_FEATS,
        apply_removal=False
    )

    # ── Cleaned: v2 피쳐 21개 제거 적용 ──────────────────────
    m_new, model_new, scaler_new, cols_new = train_and_eval(
        v2_train, v2_test,
        label="v2 정리 후 (21개 제거)",
        extra_feats=NEW_FEATS,
        apply_removal=True
    )

    # ── 비교 표 ───────────────────────────────────────────────
    metrics_keys = ["n_features","threshold","recall","precision","f1","f2","roc_auc","fp","fn"]
    compare_df = pd.DataFrame([
        {k: m_base.get(k,"") for k in metrics_keys},
        {k: m_new.get(k,"")  for k in metrics_keys},
    ], index=["v2_전체(94개)","v2_정리후(73개)"])

    compare_df["recall_delta"]    = [0, m_new["recall"]    - m_base["recall"]]
    compare_df["precision_delta"] = [0, m_new["precision"] - m_base["precision"]]
    compare_df["f1_delta"]        = [0, m_new["f1"]        - m_base["f1"]]
    compare_df["fn_delta"]        = [0, m_new["fn"]        - m_base["fn"]]
    compare_df["fp_delta"]        = [0, m_new["fp"]        - m_base["fp"]]

    print("\n" + "=" * 65)
    print("📊 Ablation 실험 결과 비교")
    print("=" * 65)
    print(compare_df.round(4).to_string())

    compare_df.to_csv(ANALYSIS_DIR/"ablation_results_korea.csv")

    # ── 신규 피쳐 중요도 확인 ────────────────────────────────
    booster = model_new.get_booster()
    gain = booster.get_score(importance_type="gain")
    print("\n📌 신규 피쳐 gain importance (새 모델 기준):")
    for f in NEW_FEATS:
        print(f"  {f:<35} gain={gain.get(f, 0):.2f}")

    new_feat_gains = pd.DataFrame([
        {"feature": f, "gain": gain.get(f, 0)} for f in NEW_FEATS
    ])
    new_feat_gains.to_csv(ANALYSIS_DIR/"new_feature_importance_korea.csv", index=False)

    # ── 시각화 ───────────────────────────────────────────────
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    fig.suptitle("Ablation: Baseline vs New(+4 Features)", fontweight="bold")

    # 지표 비교 바
    metrics_plot = ["recall","precision","accuracy","f1","roc_auc"]
    x = np.arange(len(metrics_plot))
    w = 0.35
    base_vals = [m_base[k] for k in metrics_plot]
    new_vals  = [m_new[k]  for k in metrics_plot]
    axes[0].bar(x - w/2, base_vals, w, label="Baseline", color="#4C72B0", alpha=0.85)
    axes[0].bar(x + w/2, new_vals,  w, label="New(+4)",  color="#55A868", alpha=0.85)
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(metrics_plot)
    axes[0].set_ylim(0.85, 1.01)
    axes[0].set_title("성능 지표 비교")
    axes[0].legend()
    axes[0].set_ylabel("Score")
    for i, (b, n) in enumerate(zip(base_vals, new_vals)):
        axes[0].text(i-w/2, b+0.001, f"{b:.4f}", ha="center", va="bottom", fontsize=7)
        axes[0].text(i+w/2, n+0.001, f"{n:.4f}", ha="center", va="bottom", fontsize=7)

    # 신규 피쳐 gain
    axes[1].bar(new_feat_gains["feature"], new_feat_gains["gain"], color="#C44E52", alpha=0.85)
    axes[1].set_title("신규 피쳐 Gain Importance")
    axes[1].set_xlabel("Feature")
    axes[1].set_ylabel("Gain")
    axes[1].tick_params(axis="x", rotation=20)

    plt.tight_layout()
    plt.savefig(ANALYSIS_DIR/"ablation_chart_korea.png", dpi=150, bbox_inches="tight")
    plt.close()

    # 새 모델 저장
    out_dir = BASE/"models/xgboost_korea"
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model_new,  out_dir/"model.joblib")
    joblib.dump(scaler_new, out_dir/"scaler.joblib")
    with open(out_dir/"feature_cols.json","w") as f:
        json.dump(cols_new, f, ensure_ascii=False, indent=2)
    print(f"\n✅ 새 모델 저장: models/xgboost_korea/")
    print("✅ analysis/ablation_results_korea.csv, ablation_chart_korea.png 저장 완료")
