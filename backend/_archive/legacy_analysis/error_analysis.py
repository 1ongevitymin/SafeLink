#!/usr/bin/env python3
"""
STEP 4: 오탐(FP) / 미탐(FN) 케이스 분석
기존 모델(baseline)의 예측 오류를 분석하여 피쳐 개선 아이디어를 도출한다.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from preprocessing_pipeline_new import get_feature_columns

BASE         = Path(__file__).parent.parent
ANALYSIS_DIR = Path(__file__).parent
MODEL_PATH   = BASE / "models/xgboost_phi_new/model.joblib"
SCALER_PATH  = BASE / "models/xgboost_phi_new/scaler.joblib"
TEST_CSV     = BASE / "data/test_new.csv"

# ablation_results.csv 에서 권장 threshold 읽기 (없으면 0.5)
def load_threshold():
    try:
        abl = pd.read_csv(ANALYSIS_DIR/"ablation_results.csv", index_col=0)
        return float(abl.loc["Baseline","threshold"])
    except:
        return 0.5

print("=" * 60)
print("STEP 4: 오탐(FP) / 미탐(FN) 케이스 분석")
print("=" * 60)

# ── 로드 ────────────────────────────────────────────────────
print("\n[1/5] 모델 및 데이터 로드...")
model   = joblib.load(MODEL_PATH)
scaler  = joblib.load(SCALER_PATH) if SCALER_PATH.exists() else None
test_df = pd.read_csv(TEST_CSV)
print(f"  테스트셋: {len(test_df):,}행")

numeric_cols, binary_cols = get_feature_columns(test_df)
feature_cols = numeric_cols + binary_cols
X_test = test_df[feature_cols].copy()
y_test = test_df["target"]

if scaler is not None:
    X_test[numeric_cols] = scaler.transform(X_test[numeric_cols])

threshold = load_threshold()
print(f"  사용 threshold: {threshold}")

# ── 예측 ─────────────────────────────────────────────────────
print("\n[2/5] 예측 실행...")
y_prob = model.predict_proba(X_test)[:, 1]
y_pred = (y_prob >= threshold).astype(int)

result_df = test_df.copy()
result_df["y_prob"] = y_prob
result_df["y_pred"] = y_pred

TP = ((y_pred == 1) & (y_test == 1)).sum()
TN = ((y_pred == 0) & (y_test == 0)).sum()
FP = ((y_pred == 1) & (y_test == 0)).sum()
FN = ((y_pred == 0) & (y_test == 1)).sum()
print(f"  TP={TP:,} | TN={TN:,} | FP={FP:,}(오탐) | FN={FN:,}(미탐)")
print(f"  Recall={TP/(TP+FN):.4f} | Precision={TP/(TP+FP):.4f}")

# ── FP / FN 분리 ──────────────────────────────────────────
fp_df = result_df[(y_pred == 1) & (y_test == 0)].copy()  # 정상인데 피싱으로 분류
fn_df = result_df[(y_pred == 0) & (y_test == 1)].copy()  # 피싱인데 정상으로 분류

# 원본 피쳐값 사용
fp_raw = test_df[(y_pred == 1) & (y_test == 0)].copy()
fn_raw = test_df[(y_pred == 0) & (y_test == 1)].copy()
fp_raw["y_prob"] = fp_df["y_prob"].values
fn_raw["y_prob"] = fn_df["y_prob"].values

# ── FP 패턴 분석 ──────────────────────────────────────────
print("\n[3/5] FP(오탐) 패턴 분석...")
url_col = "url"
if url_col in fp_raw.columns:
    print(f"\n  FP URL 샘플 (확률 높은 순 20개):")
    fp_sample = fp_raw.nlargest(20, "y_prob")[[url_col, "y_prob"] + binary_cols[:10]]
    print(fp_sample[[url_col,"y_prob"]].to_string(index=False))

# FP 피쳐 평균 vs 전체 정상 평균
legit_all = test_df[y_test == 0][feature_cols].mean()
fp_mean   = fp_raw[feature_cols].mean()
fp_analysis = pd.DataFrame({
    "legit_all_mean": legit_all,
    "fp_mean":        fp_mean,
}).dropna()
fp_analysis["diff"] = fp_analysis["fp_mean"] - fp_analysis["legit_all_mean"]
fp_analysis["abs_diff"] = fp_analysis["diff"].abs()
fp_top = fp_analysis.nlargest(15, "abs_diff")
print(f"\n  FP에서 일반 정상과 다른 피쳐 Top15:")
print(fp_top[["legit_all_mean","fp_mean","diff"]].round(4).to_string())

# ── FN 패턴 분석 ──────────────────────────────────────────
print("\n[4/5] FN(미탐) 패턴 분석...")
if url_col in fn_raw.columns:
    print(f"\n  FN URL 샘플 (확률 낮은 순 20개):")
    fn_sample = fn_raw.nsmallest(20, "y_prob")[[url_col, "y_prob"]]
    print(fn_sample.to_string(index=False))

phish_all = test_df[y_test == 1][feature_cols].mean()
fn_mean   = fn_raw[feature_cols].mean()
fn_analysis = pd.DataFrame({
    "phish_all_mean": phish_all,
    "fn_mean":        fn_mean,
}).dropna()
fn_analysis["diff"] = fn_analysis["fn_mean"] - fn_analysis["phish_all_mean"]
fn_analysis["abs_diff"] = fn_analysis["diff"].abs()
fn_top = fn_analysis.nlargest(15, "abs_diff")
print(f"\n  FN에서 일반 피싱과 다른 피쳐 Top15:")
print(fn_top[["phish_all_mean","fn_mean","diff"]].round(4).to_string())

# ── 저장 ─────────────────────────────────────────────────────
print("\n[5/5] 결과 저장...")
save_cols = [url_col, "target", "y_prob"] if url_col in fp_raw.columns else ["target","y_prob"]
fp_raw.sort_values("y_prob", ascending=False).to_csv(ANALYSIS_DIR/"false_positives.csv", index=False)
fn_raw.sort_values("y_prob").to_csv(ANALYSIS_DIR/"false_negatives.csv", index=False)
fp_analysis.sort_values("abs_diff",ascending=False).to_csv(ANALYSIS_DIR/"fp_feature_analysis.csv")
fn_analysis.sort_values("abs_diff",ascending=False).to_csv(ANALYSIS_DIR/"fn_feature_analysis.csv")

# ── 시각화 ───────────────────────────────────────────────────
fig, axes = plt.subplots(1, 2, figsize=(16, 7))
fig.suptitle("FP(오탐) / FN(미탐) 패턴 분석", fontweight="bold")

top10_fp = fp_top.head(10)[::-1]
colors_fp = ["#C44E52" if d > 0 else "#4C72B0" for d in top10_fp["diff"]]
axes[0].barh(top10_fp.index, top10_fp["diff"], color=colors_fp)
axes[0].axvline(0, color="black", linewidth=0.8)
axes[0].set_title("FP 피쳐 편차 (FP평균 - 전체정상평균)\n빨강=FP에서 높음, 파랑=FP에서 낮음")
axes[0].tick_params(axis="y", labelsize=8)

top10_fn = fn_top.head(10)[::-1]
colors_fn = ["#4C72B0" if d < 0 else "#C44E52" for d in top10_fn["diff"]]
axes[1].barh(top10_fn.index, top10_fn["diff"], color=colors_fn)
axes[1].axvline(0, color="black", linewidth=0.8)
axes[1].set_title("FN 피쳐 편차 (FN평균 - 전체피싱평균)\n파랑=FN에서 낮음(정상처럼 보임)")
axes[1].tick_params(axis="y", labelsize=8)

plt.tight_layout()
plt.savefig(ANALYSIS_DIR/"error_analysis_chart.png", dpi=150, bbox_inches="tight")
plt.close()

print(f"\n✅ analysis/false_positives.csv ({len(fp_raw):,}건)")
print(f"✅ analysis/false_negatives.csv ({len(fn_raw):,}건)")
print(f"✅ analysis/fp_feature_analysis.csv / fn_feature_analysis.csv")
print(f"✅ analysis/error_analysis_chart.png")

# ── 개선 힌트 출력 ──────────────────────────────────────────
print("\n" + "=" * 60)
print("💡 피쳐 개선 힌트")
print("=" * 60)
print(f"[FP 오탐 {FP:,}건] 정상 URL이 피싱으로 오분류됨:")
print(f"  → 아래 피쳐가 정상임에도 높은 값을 가짐:")
for f, row in fp_top[fp_top["diff"]>0].head(5).iterrows():
    print(f"     {f:<38} FP평균={row['fp_mean']:.3f} vs 정상평균={row['legit_all_mean']:.3f}")
print(f"\n[FN 미탐 {FN:,}건] 피싱 URL이 정상으로 오분류됨:")
print(f"  → 아래 피쳐가 피싱임에도 낮은 값을 가짐:")
for f, row in fn_top[fn_top["diff"]<0].head(5).iterrows():
    print(f"     {f:<38} FN평균={row['fn_mean']:.3f} vs 피싱평균={row['phish_all_mean']:.3f}")
print("\n완료!")
