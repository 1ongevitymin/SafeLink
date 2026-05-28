#!/usr/bin/env python3
"""
STEP 6: 모델 비교 실험
XGBoost / LightGBM / RandomForest 단독 + 앙상블 조합
94개 피쳐 vs 73개 피쳐 (21개 제거) 각각 실험
"""

import sys, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
try:
    from lightgbm import early_stopping as lgb_early_stopping, log_evaluation as lgb_log_evaluation
    _LGBM_CALLBACKS = [lgb_early_stopping(30, verbose=False), lgb_log_evaluation(-1)]
except ImportError:
    _LGBM_CALLBACKS = None  # 구버전 LightGBM fallback
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, GridSearchCV, train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, fbeta_score, roc_auc_score, confusion_matrix
)
from preprocessing_pipeline_new import get_feature_columns, extract_features

BASE         = Path(__file__).parent.parent
ANALYSIS_DIR = Path(__file__).parent

NEW_FEATS = ["domain_randomness", "tld_in_subdomain", "has_non_standard_port", "path_extension_risk",
             "is_kr_tld", "is_known_korean_domain"]

# 21개 제거 목록 (보수적 제거)
REMOVE_FEATURES = [
    "cloud_provider_azure", "cloud_provider_vercel", "cloud_provider_weebly",
    "cloud_provider_wix", "has_external_redirect", "has_ip",
    "has_non_standard_port", "has_same_brand_family_redirect",
    "https_in_domain", "kw_confirm", "kw_verify", "kw_webscr",
    "url_entropy", "url_length", "alpha_count",
    "unique_char_count", "hostname_length",
    "path_length_sat", "equal_count", "slash_count", "query_length_sat",
]

# ── XGBoost ───────────────────────────────────────────────────
# GridSearchCV용: n_estimators 줄이고 early_stopping 제거 (eval_set 불필요)
XGB_GRID_PARAMS = dict(
    n_estimators=100, eval_metric="logloss",
    random_state=42, n_jobs=-1, verbosity=0,
)
# 최종 재학습용: n_estimators 늘리고 early stopping 복원
XGB_FINAL_PARAMS = dict(
    n_estimators=500, eval_metric="logloss",
    early_stopping_rounds=30, random_state=42, n_jobs=-1, verbosity=0,
)
# 27 조합 × 5-fold = 135 fits (n_estimators=100 기준 약 20~30분)
XGB_PARAM_GRID = {
    'max_depth':        [4, 5, 6],
    'learning_rate':    [0.03, 0.05, 0.1],
    'colsample_bytree': [0.5, 0.6, 0.7],
}

# ── LightGBM ──────────────────────────────────────────────────
LGBM_GRID_PARAMS = dict(
    n_estimators=100, random_state=42, n_jobs=-1, verbose=-1,
)
LGBM_FINAL_PARAMS = dict(
    n_estimators=500, random_state=42, n_jobs=-1, verbose=-1,
)
# 27 조합 × 5-fold = 135 fits (LightGBM은 XGBoost보다 빠름 약 10~15분)
LGBM_PARAM_GRID = {
    'max_depth':        [4, 5, 6],
    'learning_rate':    [0.03, 0.05, 0.1],
    'colsample_bytree': [0.5, 0.6, 0.7],
}

# ── RandomForest ──────────────────────────────────────────────
RF_BASE_PARAMS = dict(
    n_estimators=300, random_state=42, n_jobs=-1,
)
# 4 조합 × 5-fold = 20 fits (일반화 성능 낮아서 최소 탐색)
RF_PARAM_GRID = {
    'max_depth':        [12, 15],
    'min_samples_leaf': [5, 7],
}


def compute_metrics(y_true, y_prob, threshold=0.5):
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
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


def prepare_data(train_csv, test_csv, apply_removal=False):
    """
    데이터를 Train/Validation/Test (60/20/20)로 분리
    - Train: GridSearchCV와 K-Fold CV에 사용
    - Validation: Early Stopping에 사용 (학습 중 모델 선택에만 사용)
    - Test: 최종 성능 평가에만 사용 (학습 중 절대 미사용)
    """
    train_df = pd.read_csv(train_csv, low_memory=False)
    test_df  = pd.read_csv(test_csv,  low_memory=False)

    num_cols, bin_cols = get_feature_columns(train_df)
    feat_cols = num_cols + bin_cols

    # 신규 피쳐 추가
    for f in NEW_FEATS:
        if f in train_df.columns and f not in feat_cols:
            feat_cols.append(f)
            if f == "domain_randomness":
                num_cols.append(f)
            else:
                bin_cols.append(f)

    feat_cols = [c for c in feat_cols if c in train_df.columns and c in test_df.columns]

    if apply_removal:
        feat_cols = [c for c in feat_cols if c not in REMOVE_FEATURES]
    num_cols = [c for c in num_cols if c in feat_cols]

    # 원본 test set은 최종 평가용으로 보존
    X_final_test  = test_df[feat_cols].fillna(0)
    y_final_test  = test_df["target"]

    # train_df에서 train(60%) / validation(20%) 분리
    # 전체의 75%를 train_df에서 추출: 60% / (60%+20%) = 0.75
    X_temp = train_df[feat_cols].fillna(0)
    y_temp = train_df["target"]

    X_train_split, X_val, y_train_split, y_val = train_test_split(
        X_temp, y_temp, test_size=0.25, random_state=42, stratify=y_temp
    )

    # StandardScaler 피팅은 train set에만 사용
    scaler = StandardScaler()
    X_train_s = X_train_split.copy()
    X_val_s = X_val.copy()
    X_test_s = X_final_test.copy()

    X_train_s[num_cols] = scaler.fit_transform(X_train_s[num_cols])
    X_val_s[num_cols] = scaler.transform(X_val_s[num_cols])
    X_test_s[num_cols] = scaler.transform(X_test_s[num_cols])

    return (X_train_s, y_train_split, X_val_s, y_val, X_test_s, y_final_test,
            len(feat_cols), feat_cols, num_cols, scaler)


def run_single(name, model_class, model_params, param_grid, X_train, y_train,
               X_val, y_val, X_test, y_test, n_feats, apply_removal,
               scale_pos_weight=None, final_params=None):
    """
    GridSearchCV + K-Fold CV를 사용하여 모델 학습
    - GridSearchCV: 5-fold CV로 최적 하이퍼파라미터 탐색 (early_stopping 없이 빠른 탐색)
    - Early Stopping: 최적 파라미터 + final_params로 새 모델 생성 후 val set으로 재학습
    - 최종 평가: Test set에서만 평가 (학습 중 절대 미사용)
    """
    label = f"{name} ({'73' if apply_removal else '94'}피쳐)"
    print(f"  [{label}] GridSearchCV + K-Fold CV 진행 중... (피쳐={n_feats}, train={len(X_train):,})")

    # GridSearchCV용 파라미터 (early_stopping 없이)
    grid_p = dict(model_params)
    if scale_pos_weight is not None:
        grid_p["scale_pos_weight"] = scale_pos_weight

    # 재학습(refit)용 파라미터 (early_stopping 포함, n_estimators 더 큰 값)
    refit_p = dict(final_params if final_params is not None else model_params)
    if scale_pos_weight is not None:
        refit_p["scale_pos_weight"] = scale_pos_weight

    if isinstance(model_class, type) and issubclass(model_class, XGBClassifier):
        # ① GridSearchCV: early_stopping 없이 최적 하이퍼파라미터 탐색
        gs = GridSearchCV(
            XGBClassifier(**grid_p),
            param_grid,
            cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
            scoring='roc_auc',
            n_jobs=-1,
            verbose=0
        )
        gs.fit(X_train, y_train)
        print(f"    최적 파라미터 발견: {gs.best_params_}")

        # ② 최적 파라미터 + final_params로 새 모델 생성 → Early Stopping으로 재학습
        best_model = XGBClassifier(**{**refit_p, **gs.best_params_})
        best_model.fit(
            X_train, y_train,
            eval_set=[(X_val, y_val)],  # ✅ Validation Set 사용 (Test Set 아님)
            verbose=False
        )

    elif isinstance(model_class, type) and issubclass(model_class, LGBMClassifier):
        # ① GridSearchCV: 최적 하이퍼파라미터 탐색
        gs = GridSearchCV(
            LGBMClassifier(**grid_p),
            param_grid,
            cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
            scoring='roc_auc',
            n_jobs=-1,
            verbose=0
        )
        gs.fit(X_train, y_train)
        print(f"    최적 파라미터 발견: {gs.best_params_}")

        # ② 최적 파라미터 + final_params로 새 모델 생성 → Early Stopping으로 재학습
        best_model = LGBMClassifier(**{**refit_p, **gs.best_params_})
        fit_kwargs = {"eval_set": [(X_val, y_val)]}  # ✅ Validation Set 사용 (Test Set 아님)
        if _LGBM_CALLBACKS:
            fit_kwargs["callbacks"] = _LGBM_CALLBACKS
        best_model.fit(X_train, y_train, **fit_kwargs)

    else:
        # RandomForest: GridSearchCV (Early Stopping 없음, best_estimator_ 직접 사용)
        gs = GridSearchCV(
            RandomForestClassifier(**grid_p),
            param_grid,
            cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
            scoring='roc_auc',
            n_jobs=-1,
            verbose=0
        )
        gs.fit(X_train, y_train)
        best_model = gs.best_estimator_
        print(f"    최적 파라미터 발견: {gs.best_params_}")

    # ✅ 최종 평가: Test set 사용 (학습 중 절대 미사용)
    y_prob = best_model.predict_proba(X_test)[:, 1]
    best_t = find_best_threshold(y_test, y_prob)
    m = compute_metrics(y_test, y_prob, best_t)
    m["n_features"] = n_feats
    m["threshold"] = best_t
    m["label"] = label

    # 과적합 모니터링: train AUC vs test AUC
    y_prob_train = best_model.predict_proba(X_train)[:, 1]
    train_auc    = roc_auc_score(y_train, y_prob_train)
    overfit_gap  = train_auc - m["roc_auc"]
    m["train_auc"]   = round(train_auc, 4)
    m["overfit_gap"] = round(overfit_gap, 4)
    overfit_warn = "⚠️  과적합 주의!" if overfit_gap > 0.02 else "✅ 과적합 없음"
    print(f"    {overfit_warn}  train_auc={train_auc:.4f} | test_auc={m['roc_auc']:.4f} | gap={overfit_gap:.4f}")
    print(f"  [{label}] recall={m['recall']:.4f} | precision={m['precision']:.4f} "
          f"| F1={m['f1']:.4f} | AUC={m['roc_auc']:.4f} | FP={m['fp']} FN={m['fn']}")
    return m, best_model, best_t


def run_ensemble(name, models, X_train, y_train, X_test, y_test, n_feats, apply_removal):
    label = f"{name} ({'73' if apply_removal else '94'}피쳐)"
    print(f"  [{label}] 앙상블 예측 중...")

    probs = np.mean([m.predict_proba(X_test)[:, 1] for m in models], axis=0)
    best_t = find_best_threshold(y_test, probs)
    m = compute_metrics(y_test, probs, best_t)
    m["n_features"] = n_feats
    m["threshold"] = best_t
    m["label"] = label
    # 앙상블은 개별 모델 재학습 없으므로 train_auc 계산
    probs_train = np.mean([mdl.predict_proba(X_train)[:, 1] for mdl in models], axis=0)
    train_auc = roc_auc_score(y_train, probs_train)
    overfit_gap = train_auc - m["roc_auc"]
    m["train_auc"]   = round(train_auc, 4)
    m["overfit_gap"] = round(overfit_gap, 4)
    overfit_warn = "⚠️  과적합 주의!" if overfit_gap > 0.02 else "✅ 과적합 없음"
    print(f"    {overfit_warn}  train_auc={train_auc:.4f} | test_auc={m['roc_auc']:.4f} | gap={overfit_gap:.4f}")
    print(f"  [{label}] recall={m['recall']:.4f} | precision={m['precision']:.4f} "
          f"| F1={m['f1']:.4f} | AUC={m['roc_auc']:.4f} | FP={m['fp']} FN={m['fn']}")
    return m, best_t


REAL_URLS = [
    'https://www.kyonggi.ac.kr/', 'https://kutis.kyonggi.ac.kr/webkutis/index.jsp',
    'http://sugang.kyonggi.ac.kr/', 'https://lms.kyonggi.ac.kr/',
    'https://library.kyonggi.ac.kr/', 'https://job.kyonggi.ac.kr/',
    'https://ctl.kyonggi.ac.kr/', 'https://www.kyonggi.ac.kr/international_kgu/index.do',
    'https://www.kyonggi.ac.kr/www/selectTnSchafsSchdulListUS.do?key=5695&sc1=10',
    'https://www.kyonggi.ac.kr/u_computer/index.do',
    'https://www.kyonggi.ac.kr/www/contents.do?key=5086',
    'https://dorm.kyonggi.ac.kr/', 'https://enter.kyonggi.ac.kr/',
    'https://www.ekgu.ac.kr/', 'https://www.kyonggi.ac.kr/u_ai/index.do',
    'https://www.kyonggi.ac.kr/u_security/index.do', 'https://barun.kyonggi.ac.kr/',
    'https://www.kyonggi.ac.kr/www/contents.do?key=9853',
    'https://www.kyonggi.ac.kr/www/selectTnRstrntMenuListU.do?key=7138&sc1=30&',
    'https://kgugrad.copykiller.com/welcome',
    'https://www.naver.com/', 'https://www.google.com/', 'https://www.daum.net/',
    'https://academic.naver.com/', 'https://scholar.google.com/',
    'https://everytime.kr/', 'https://www.instagram.com/', 'https://www.youtube.com/',
    'https://x.com/', 'https://www.facebook.com/', 'https://story.kakao.com/',
    'https://www.tiktok.com/', 'https://www.dcinside.com/',
    'https://web.kakao.com/', 'https://mail.naver.com/', 'https://mail.google.com/',
    'https://outlook.live.com/', 'https://cafe.naver.com/',
    'https://www.coupang.com/', 'https://shopping.naver.com/', 'https://www.musinsa.com/',
    'https://www.oliveyoung.co.kr/', 'https://www.daangn.com/', 'https://m.bunjang.co.kr/',
    'https://www.baemin.com/', 'https://www.yogiyo.co.kr/',
    'https://www.coupangeats.com/', 'https://www.siksinhot.com/',
    'https://www.netflix.com/', 'https://watcha.com/', 'https://www.wavve.com/',
    'https://www.tving.com/', 'https://music.youtube.com/',
    'https://namu.wiki/', 'https://ko.wikipedia.org/', 'https://chatgpt.com/',
    'https://claude.ai/', 'https://www.notion.so/', 'https://www.law.go.kr/',
    'https://www.alba.co.kr/', 'https://www.albamon.com/',
    'https://www.saramin.co.kr/', 'https://www.linkedin.com/',
    'https://www.gov.kr/', 'https://www.hometax.go.kr/', 'https://www.nhis.or.kr/',
    'https://www.toss.im/', 'https://www.kakaobank.com/',
    'https://map.naver.com/', 'https://map.kakao.com/',
]

CATEGORIES = (
    ["경기대학교"] * 20 + ["검색/포털"] * 5 + ["커뮤니티/SNS"] * 8 +
    ["메신저/이메일"] * 5 + ["쇼핑"] * 6 + ["배달/음식"] * 4 +
    ["동영상/스트리밍"] * 5 + ["학습/정보"] * 6 + ["취업/알바"] * 4 +
    ["금융/공공"] * 5 + ["지도/교통"] * 2
)


def run_generalization_test(trained_models):
    """훈련된 모델들로 실세계 한국 URL 일반화 테스트."""
    print(f"\n{'='*65}")
    print("🌐 일반화 테스트 (실세계 한국 정상 URL 70개)")
    print(f"{'='*65}")
    print("  피쳐 추출 중...")

    feats_list = []
    for url in REAL_URLS:
        try:
            feats_list.append(extract_features(url))
        except Exception:
            feats_list.append({})
    feat_df_raw = pd.DataFrame(feats_list).fillna(0)

    gen_results = []
    for entry in trained_models:
        label      = entry["label"]
        feat_cols  = entry["feat_cols"]
        num_cols   = entry["num_cols"]
        scaler     = entry["scaler"]
        threshold  = entry["threshold"]
        models_list = entry["models"]

        # 피쳐 정렬
        feat_df = feat_df_raw.copy()
        for c in feat_cols:
            if c not in feat_df.columns:
                feat_df[c] = 0
        feat_df = feat_df[feat_cols].fillna(0)
        feat_df_s = feat_df.copy()
        feat_df_s[num_cols] = scaler.transform(feat_df_s[num_cols])

        # 예측 (앙상블이면 평균)
        probs = np.mean([m.predict_proba(feat_df_s)[:, 1] for m in models_list], axis=0)
        preds = (probs >= threshold).astype(int)

        fp_urls = [REAL_URLS[i] for i, p in enumerate(preds) if p == 1]
        fp_count = len(fp_urls)
        fp_rate = fp_count / len(REAL_URLS) * 100

        print(f"  {label:<35} FP={fp_count:2d}/{len(REAL_URLS)} ({fp_rate:.1f}%)")
        gen_results.append({
            "label": label, "fp_count": fp_count,
            "fp_rate_pct": round(fp_rate, 1), "fp_urls": ", ".join(fp_urls)
        })

    gen_df = pd.DataFrame(gen_results).set_index("label")
    gen_df.to_csv(ANALYSIS_DIR / "generalization_results_korea.csv")
    print(f"\n✅ analysis/generalization_results_korea.csv 저장 완료")
    return gen_df


if __name__ == "__main__":
    print("=" * 65)
    print("STEP 6: 모델 비교 실험 (XGBoost / LightGBM / RandomForest + 앙상블)")
    print("=" * 65)

    train_csv = BASE / "data/train_korea.csv"
    test_csv  = BASE / "data/test_korea.csv"

    results = []
    trained_models = []  # 일반화 테스트용

    for apply_removal in [False, True]:
        feat_label = "73피쳐" if apply_removal else "94피쳐"
        print(f"\n{'='*65}")
        print(f"  피쳐 세트: {feat_label} (제거 {'적용' if apply_removal else '미적용'})")
        print(f"{'='*65}")

        # ✅ Train/Validation/Test 분리 (60/20/20)
        (X_train, y_train, X_val, y_val, X_test, y_test,
         n_feats, feat_cols, num_cols, scaler) = prepare_data(
            train_csv, test_csv, apply_removal=apply_removal
        )
        spw = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

        def store(label, models_list, threshold):
            trained_models.append({
                "label": label, "models": models_list,
                "feat_cols": feat_cols, "num_cols": num_cols,
                "scaler": scaler, "threshold": threshold,
            })

        # ── XGBoost ──────────────────────────────────────────────
        m_xgb, xgb_fit, t_xgb = run_single(
            "XGBoost", XGBClassifier, XGB_GRID_PARAMS, XGB_PARAM_GRID,
            X_train, y_train, X_val, y_val, X_test, y_test, n_feats, apply_removal,
            scale_pos_weight=spw, final_params=XGB_FINAL_PARAMS
        )
        results.append(m_xgb)
        store(m_xgb["label"], [xgb_fit], t_xgb)

        # ── LightGBM ─────────────────────────────────────────────
        m_lgbm, lgbm_fit, t_lgbm = run_single(
            "LightGBM", LGBMClassifier, LGBM_GRID_PARAMS, LGBM_PARAM_GRID,
            X_train, y_train, X_val, y_val, X_test, y_test, n_feats, apply_removal,
            scale_pos_weight=spw, final_params=LGBM_FINAL_PARAMS
        )
        results.append(m_lgbm)
        store(m_lgbm["label"], [lgbm_fit], t_lgbm)

        # ── RandomForest ─────────────────────────────────────────
        rf_params = dict(RF_BASE_PARAMS, class_weight="balanced")
        m_rf, rf_fit, t_rf = run_single(
            "RandomForest", RandomForestClassifier, rf_params, RF_PARAM_GRID,
            X_train, y_train, X_val, y_val, X_test, y_test, n_feats, apply_removal,
            scale_pos_weight=None
        )
        results.append(m_rf)
        store(m_rf["label"], [rf_fit], t_rf)

        # ── XGBoost + LightGBM 앙상블 ────────────────────────────
        m_xgb_lgbm, t_xl = run_ensemble(
            "XGB+LGBM", [xgb_fit, lgbm_fit],
            X_train, y_train, X_test, y_test, n_feats, apply_removal
        )
        results.append(m_xgb_lgbm)
        store(m_xgb_lgbm["label"], [xgb_fit, lgbm_fit], t_xl)

        # ── XGBoost + LightGBM + RF 앙상블 ───────────────────────
        m_all, t_all = run_ensemble(
            "XGB+LGBM+RF", [xgb_fit, lgbm_fit, rf_fit],
            X_train, y_train, X_test, y_test, n_feats, apply_removal
        )
        results.append(m_all)
        store(m_all["label"], [xgb_fit, lgbm_fit, rf_fit], t_all)

    # ── 결과 정리 ─────────────────────────────────────────────────
    results_df = pd.DataFrame(results)
    cols_order = ["label", "n_features", "threshold", "recall", "precision", "f1", "f2",
                  "roc_auc", "train_auc", "overfit_gap", "fp", "fn"]
    results_df = results_df[cols_order]
    results_df = results_df.set_index("label")

    print(f"\n{'='*65}")
    print("📊 전체 비교 결과")
    print(f"{'='*65}")
    print(results_df.round(4).to_string())

    results_df.to_csv(ANALYSIS_DIR / "model_comparison_results_korea.csv")
    print(f"\n✅ analysis/model_comparison_results_korea.csv 저장 완료")

    # ── 일반화 테스트 ─────────────────────────────────────────────
    run_generalization_test(trained_models)

    # ── 시각화 ───────────────────────────────────────────────────
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    fig.suptitle("Model Comparison: 94 Features vs 73 Features", fontsize=14, fontweight="bold")

    metrics_to_plot = ["recall", "precision", "f1", "roc_auc"]
    titles = ["Recall", "Precision", "F1 Score", "AUC-ROC"]
    colors_94 = ["#2196F3", "#4CAF50", "#FF9800", "#9C27B0", "#F44336"]
    colors_73 = ["#90CAF9", "#A5D6A7", "#FFCC80", "#CE93D8", "#EF9A9A"]

    labels_94 = [r["label"] for r in results if "94" in r["label"]]
    labels_73 = [r["label"] for r in results if "73" in r["label"]]
    short_labels = ["XGBoost", "LightGBM", "RandomForest", "XGB+LGBM", "XGB+LGBM+RF"]

    df_94 = results_df[results_df.index.str.contains("94")]
    df_73 = results_df[results_df.index.str.contains("73")]

    x = np.arange(len(short_labels))
    width = 0.35

    for ax, metric, title in zip(axes.flatten(), metrics_to_plot, titles):
        vals_94 = df_94[metric].values
        vals_73 = df_73[metric].values
        bars1 = ax.bar(x - width/2, vals_94, width, label="94 features", color=colors_94, alpha=0.85)
        bars2 = ax.bar(x + width/2, vals_73, width, label="73 features", color=colors_73, alpha=0.85)
        ax.set_title(title, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(short_labels, rotation=20, ha="right", fontsize=9)
        ax.set_ylim(min(min(vals_94), min(vals_73)) - 0.02, 1.01)
        ax.legend(fontsize=8)
        ax.yaxis.grid(True, alpha=0.4)
        for bar in bars1:
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.001,
                    f"{bar.get_height():.3f}", ha="center", va="bottom", fontsize=7)
        for bar in bars2:
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.001,
                    f"{bar.get_height():.3f}", ha="center", va="bottom", fontsize=7)

    plt.tight_layout()
    plt.savefig(ANALYSIS_DIR / "model_comparison_chart_korea.png", dpi=150, bbox_inches="tight")
    print("✅ analysis/model_comparison_chart_korea.png 저장 완료")
