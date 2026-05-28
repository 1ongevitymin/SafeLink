#!/usr/bin/env python3
"""
STEP 5: 일반화 실험 - make_test_urls.py 의 실세계 한국 URL 대상
Baseline 모델과 New(+4feats) 모델 양쪽으로 예측하여 비교.
모든 URL은 정상(target=0)이어야 하므로, 피싱으로 분류되면 오탐.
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
from preprocessing_pipeline_new import extract_features, get_feature_columns
from sklearn.preprocessing import StandardScaler

BASE         = Path(__file__).parent.parent
ANALYSIS_DIR = Path(__file__).parent

# 실세계 URL 목록 (make_test_urls.py 에서 가져옴)
REAL_URLS = [
    # 경기대학교
    'https://www.kyonggi.ac.kr/',
    'https://kutis.kyonggi.ac.kr/webkutis/index.jsp',
    'http://sugang.kyonggi.ac.kr/',
    'https://lms.kyonggi.ac.kr/',
    'https://library.kyonggi.ac.kr/',
    'https://job.kyonggi.ac.kr/',
    'https://ctl.kyonggi.ac.kr/',
    'https://www.kyonggi.ac.kr/international_kgu/index.do',
    'https://www.kyonggi.ac.kr/www/selectTnSchafsSchdulListUS.do?key=5695&sc1=10',
    'https://www.kyonggi.ac.kr/u_computer/index.do',
    'https://www.kyonggi.ac.kr/www/contents.do?key=5086',
    'https://dorm.kyonggi.ac.kr/',
    'https://enter.kyonggi.ac.kr/',
    'https://www.ekgu.ac.kr/',
    'https://www.kyonggi.ac.kr/u_ai/index.do',
    'https://www.kyonggi.ac.kr/u_security/index.do',
    'https://barun.kyonggi.ac.kr/',
    'https://www.kyonggi.ac.kr/www/contents.do?key=9853',
    'https://www.kyonggi.ac.kr/www/selectTnRstrntMenuListU.do?key=7138&sc1=30&',
    'https://kgugrad.copykiller.com/welcome',
    # 검색/포털
    'https://www.naver.com/',
    'https://www.google.com/',
    'https://www.daum.net/',
    'https://academic.naver.com/',
    'https://scholar.google.com/',
    # 커뮤니티/SNS
    'https://everytime.kr/',
    'https://www.instagram.com/',
    'https://www.youtube.com/',
    'https://x.com/',
    'https://www.facebook.com/',
    'https://story.kakao.com/',
    'https://www.tiktok.com/',
    'https://www.dcinside.com/',
    # 메신저/이메일
    'https://web.kakao.com/',
    'https://mail.naver.com/',
    'https://mail.google.com/',
    'https://outlook.live.com/',
    'https://cafe.naver.com/',
    # 쇼핑
    'https://www.coupang.com/',
    'https://shopping.naver.com/',
    'https://www.musinsa.com/',
    'https://www.oliveyoung.co.kr/',
    'https://www.daangn.com/',
    'https://m.bunjang.co.kr/',
    # 배달/음식
    'https://www.baemin.com/',
    'https://www.yogiyo.co.kr/',
    'https://www.coupangeats.com/',
    'https://www.siksinhot.com/',
    # 동영상/스트리밍
    'https://www.netflix.com/',
    'https://watcha.com/',
    'https://www.wavve.com/',
    'https://www.tving.com/',
    'https://music.youtube.com/',
    # 학습/정보
    'https://namu.wiki/',
    'https://ko.wikipedia.org/',
    'https://chatgpt.com/',
    'https://claude.ai/',
    'https://www.notion.so/',
    'https://www.law.go.kr/',
    # 취업/알바
    'https://www.alba.co.kr/',
    'https://www.albamon.com/',
    'https://www.saramin.co.kr/',
    'https://www.linkedin.com/',
    # 금융/공공
    'https://www.gov.kr/',
    'https://www.hometax.go.kr/',
    'https://www.nhis.or.kr/',
    'https://www.toss.im/',
    'https://www.kakaobank.com/',
    # 지도/교통
    'https://map.naver.com/',
    'https://map.kakao.com/',
]

CATEGORIES = (
    ["경기대학교"] * 20 +
    ["검색/포털"] * 5 +
    ["커뮤니티/SNS"] * 8 +
    ["메신저/이메일"] * 5 +
    ["쇼핑"] * 6 +
    ["배달/음식"] * 4 +
    ["동영상/스트리밍"] * 5 +
    ["학습/정보"] * 6 +
    ["취업/알바"] * 4 +
    ["금융/공공"] * 5 +
    ["지도/교통"] * 2
)

def predict_with_model(model_path, scaler_path, feat_cols_path, urls):
    """모델로 URL 배치 예측."""
    model  = joblib.load(model_path)
    scaler = joblib.load(scaler_path) if Path(scaler_path).exists() else None

    feat_cols = None
    if Path(feat_cols_path).exists():
        with open(feat_cols_path) as f:
            feat_cols = json.load(f)

    feats_list = []
    for url in urls:
        try:
            f = extract_features(url)
        except Exception:
            f = {}
        feats_list.append(f)

    feat_df = pd.DataFrame(feats_list).fillna(0)

    # 필요한 컬럼 맞추기
    if feat_cols:
        for c in feat_cols:
            if c not in feat_df.columns:
                feat_df[c] = 0
        feat_df = feat_df[feat_cols]
    else:
        # 기존 feature_columns 사용
        dummy = feat_df.copy()
        num_cols, bin_cols = get_feature_columns(dummy)
        all_cols = [c for c in num_cols + bin_cols if c in feat_df.columns]
        num_cols = [c for c in num_cols if c in all_cols]
        feat_df = feat_df[all_cols]

    if scaler is not None:
        if feat_cols:
            # numeric만 스케일
            num_cols = [c for c in feat_df.columns
                        if feat_df[c].dtype in [np.float64, np.float32]
                        and feat_df[c].max() > 1.5]
        try:
            feat_df_s = feat_df.copy()
            feat_df_s = feat_df_s.astype(float)
            feat_df_s[num_cols] = scaler.transform(feat_df_s[num_cols])
        except Exception:
            feat_df_s = feat_df.copy()
    else:
        feat_df_s = feat_df.copy()

    probs = model.predict_proba(feat_df_s)[:, 1]
    return probs


if __name__ == "__main__":
    print("=" * 60)
    print("STEP 5: 일반화 실험 (실세계 한국 정상 URL)")
    print("=" * 60)
    print(f"  총 {len(REAL_URLS)}개 URL (모두 정상, target=0)")

    # ── Baseline 예측 ─────────────────────────────────────────
    print("\n[1/3] Baseline 모델 예측...")
    base_model_path  = BASE / "models/lgbm_korea/model.joblib"
    base_scaler_path = BASE / "models/lgbm_korea/scaler.joblib"
    base_feat_path   = BASE / "models/lgbm_korea/feature_cols.json"  # 없어도 됨

    base_probs = predict_with_model(base_model_path, base_scaler_path, base_feat_path, REAL_URLS)

    # ── New 모델 예측 (있을 경우) ─────────────────────────────
    new_model_path  = BASE / "models/xgboost_phi_new_v2/model.joblib"
    new_scaler_path = BASE / "models/xgboost_phi_new_v2/scaler.joblib"
    new_feat_path   = BASE / "models/xgboost_phi_new_v2/feature_cols.json"

    new_probs = None
    if new_model_path.exists():
        print("[2/3] New(+4feats) 모델 예측...")
        new_probs = predict_with_model(new_model_path, new_scaler_path, new_feat_path, REAL_URLS)
    else:
        print("[2/3] New 모델 없음 → Baseline만 분석")

    # ── 결과 정리 ────────────────────────────────────────────
    print("\n[3/3] 결과 분석 및 저장...")
    THRESHOLD = 0.5  # generalization test용 기본 threshold

    result_df = pd.DataFrame({
        "url":         REAL_URLS,
        "category":    CATEGORIES,
        "base_prob":   base_probs,
        "base_pred":   (base_probs >= THRESHOLD).astype(int),
    })
    if new_probs is not None:
        result_df["new_prob"] = new_probs
        result_df["new_pred"] = (new_probs >= THRESHOLD).astype(int)

    result_df["risk_level"] = result_df["base_prob"].apply(
        lambda p: "🔴 위험" if p >= 0.7 else ("🟡 주의" if p >= 0.4 else "🟢 안전")
    )

    # 저장
    result_df.to_csv(ANALYSIS_DIR/"generalization_results.csv", index=False)

    # ── 출력 ─────────────────────────────────────────────────
    print("\n" + "=" * 75)
    print(f"{'URL':<55} {'Base확률':>8} {'판정':>8}")
    print("-" * 75)
    for _, row in result_df.iterrows():
        url_disp = str(row["url"])[:52] + ".." if len(str(row["url"])) > 54 else str(row["url"])
        flag = "⚠️ 오탐!" if row["base_pred"] == 1 else ""
        print(f"{url_disp:<55} {row['base_prob']:>8.4f} {row['risk_level']:>6} {flag}")

    base_fp = (result_df["base_pred"] == 1).sum()
    print(f"\n📊 Baseline 오탐(FP): {base_fp}/{len(REAL_URLS)} ({base_fp/len(REAL_URLS)*100:.1f}%)")
    if new_probs is not None:
        new_fp = (result_df["new_pred"] == 1).sum()
        print(f"📊 New(+4) 오탐(FP): {new_fp}/{len(REAL_URLS)} ({new_fp/len(REAL_URLS)*100:.1f}%)")

    # 카테고리별 평균 확률
    print("\n카테고리별 평균 피싱 확률 (높을수록 오탐 위험):")
    cat_summary = result_df.groupby("category")["base_prob"].agg(["mean","max","count"])
    cat_summary.columns = ["평균확률","최대확률","URL수"]
    print(cat_summary.sort_values("평균확률", ascending=False).round(4).to_string())

    # ── 시각화 ───────────────────────────────────────────────
    fig, axes = plt.subplots(1, 2, figsize=(16, 7))
    fig.suptitle("일반화 실험: 실세계 정상 URL 피싱 확률 분포", fontweight="bold")

    # (A) URL별 확률 bar
    colors = ["#C44E52" if p >= THRESHOLD else ("#F4A460" if p >= 0.3 else "#55A868")
              for p in result_df["base_prob"]]
    axes[0].bar(range(len(REAL_URLS)), result_df["base_prob"], color=colors, alpha=0.8)
    axes[0].axhline(THRESHOLD, color="red", linestyle="--", linewidth=1, label=f"Threshold={THRESHOLD}")
    axes[0].axhline(0.3, color="orange", linestyle=":", linewidth=1, label="주의선=0.3")
    axes[0].set_xlabel("URL Index")
    axes[0].set_ylabel("피싱 확률")
    axes[0].set_title(f"URL별 피싱 확률 (빨강=오탐, n={len(REAL_URLS)})")
    axes[0].legend()

    # (B) 카테고리별 평균
    cat_data = result_df.groupby("category")["base_prob"].mean().sort_values(ascending=False)
    colors_cat = ["#C44E52" if v >= 0.3 else "#4C72B0" for v in cat_data.values]
    axes[1].barh(cat_data.index, cat_data.values, color=colors_cat, alpha=0.85)
    axes[1].axvline(THRESHOLD, color="red", linestyle="--", linewidth=1)
    axes[1].set_title("카테고리별 평균 피싱 확률")
    axes[1].set_xlabel("평균 피싱 확률")
    axes[1].tick_params(axis="y", labelsize=9)

    plt.tight_layout()
    plt.savefig(ANALYSIS_DIR/"generalization_chart.png", dpi=150, bbox_inches="tight")
    plt.close()

    print(f"\n✅ analysis/generalization_results.csv 저장")
    print(f"✅ analysis/generalization_chart.png 저장")
    print("\n완료!")
