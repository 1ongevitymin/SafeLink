#!/usr/bin/env python3
"""
STEP 1: 피쳐 중요도 & 방향성 분석
- XGBoost gain/cover/weight importance (3종)
- Permutation Importance (sklearn)
- 방향성 분석: 피쳐별 정상(0) vs 피싱(1) 평균값 비교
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
from sklearn.inspection import permutation_importance
from preprocessing_pipeline_new import get_feature_columns

BASE         = Path(__file__).parent.parent
ANALYSIS_DIR = Path(__file__).parent
MODEL_PATH   = BASE / "models/xgboost_phi_new/model.joblib"
SCALER_PATH  = BASE / "models/xgboost_phi_new/scaler.joblib"
TEST_CSV     = BASE / "data/test_new.csv"

print("=" * 60)
print("STEP 1: 피쳐 중요도 & 방향성 분석")
print("=" * 60)

# ── 로드 ────────────────────────────────────────────────────
print("\n[1/5] 모델 및 데이터 로드...")
model    = joblib.load(MODEL_PATH)
scaler   = joblib.load(SCALER_PATH) if SCALER_PATH.exists() else None
test_df  = pd.read_csv(TEST_CSV)
print(f"  테스트셋: {len(test_df):,}행 | target: {test_df['target'].value_counts().to_dict()}")

numeric_cols, binary_cols = get_feature_columns(test_df)
feature_cols = numeric_cols + binary_cols
X_test = test_df[feature_cols].copy()
y_test = test_df["target"]

X_scaled = X_test.copy()
if scaler is not None:
    X_scaled[numeric_cols] = scaler.transform(X_scaled[numeric_cols])
print(f"  피쳐 수: {len(feature_cols)}개")

# ── 1. XGBoost 내장 Importance ──────────────────────────────
print("\n[2/5] XGBoost 내장 importance 계산...")
booster    = model.get_booster()
imp_gain   = booster.get_score(importance_type="gain")
imp_cover  = booster.get_score(importance_type="cover")
imp_weight = booster.get_score(importance_type="weight")

imp_df = pd.DataFrame({"feature": feature_cols}).set_index("feature")
imp_df["gain"]   = pd.Series(imp_gain)
imp_df["cover"]  = pd.Series(imp_cover)
imp_df["weight"] = pd.Series(imp_weight)
imp_df = imp_df.fillna(0)

for col in ["gain", "cover", "weight"]:
    m = imp_df[col].max()
    imp_df[f"{col}_norm"] = imp_df[col] / m if m > 0 else 0.0

imp_df["xgb_composite"] = (
    imp_df["gain_norm"] * 0.6 +
    imp_df["cover_norm"] * 0.25 +
    imp_df["weight_norm"] * 0.15
)
imp_df = imp_df.sort_values("xgb_composite", ascending=False)

print("  Top 10 (gain):")
for feat, row in imp_df.nlargest(10, "gain").iterrows():
    print(f"    {feat:<45} gain={row['gain']:.1f}")

# ── 2. Permutation Importance ──────────────────────────────
print("\n[3/5] Permutation Importance 계산 중 (n_repeats=10)...")
perm = permutation_importance(
    model, X_scaled, y_test,
    n_repeats=10, random_state=42, scoring="f1", n_jobs=1
)
perm_df = pd.DataFrame({
    "feature":   feature_cols,
    "perm_mean": perm.importances_mean,
    "perm_std":  perm.importances_std,
}).set_index("feature")
perm_df["perm_mean_clip"] = perm_df["perm_mean"].clip(lower=0)
m = perm_df["perm_mean_clip"].max()
perm_df["perm_norm"] = perm_df["perm_mean_clip"] / m if m > 0 else 0.0

print("  Top 10 (permutation):")
for feat, row in perm_df.nlargest(10, "perm_mean").iterrows():
    print(f"    {feat:<45} mean={row['perm_mean']:.4f} ±{row['perm_std']:.4f}")

# ── 3. 방향성 분석 ─────────────────────────────────────────
print("\n[4/5] 방향성 분석 (정상 vs 피싱 평균값)...")
legit_mean = test_df[test_df["target"] == 0][feature_cols].mean()
phish_mean = test_df[test_df["target"] == 1][feature_cols].mean()
dir_df = pd.DataFrame({"legit_mean": legit_mean, "phish_mean": phish_mean})
dir_df["diff"]      = dir_df["phish_mean"] - dir_df["legit_mean"]
dir_df["direction"] = dir_df["diff"].apply(
    lambda x: "↑ 피싱 높음" if x > 0.01 else ("↓ 정상 높음" if x < -0.01 else "→ 유사")
)
dir_df["abs_diff"] = dir_df["diff"].abs()

# ── 4. 병합 저장 ────────────────────────────────────────────
print("\n[5/5] 결과 저장 및 시각화...")
result_df = imp_df[["gain","cover","weight","xgb_composite"]].join(
    perm_df[["perm_mean","perm_std","perm_norm"]]
).join(dir_df[["legit_mean","phish_mean","diff","direction","abs_diff"]])
result_df["final_rank"] = (
    result_df["xgb_composite"].fillna(0) * 0.5 +
    result_df["perm_norm"].fillna(0) * 0.5
)
result_df = result_df.sort_values("final_rank", ascending=False)
result_df.index.name = "feature"
result_df.to_csv(ANALYSIS_DIR / "shap_results.csv")
dir_df.sort_values("abs_diff", ascending=False).to_csv(ANALYSIS_DIR / "feature_direction.csv")

# ── 5. 시각화 ──────────────────────────────────────────────
fig, axes = plt.subplots(1, 3, figsize=(24, 10))
fig.suptitle("Feature Importance & Direction Analysis", fontsize=14, fontweight="bold")

# (A) XGBoost Gain Top-25
top25 = imp_df.nlargest(25, "gain")[::-1]
axes[0].barh(top25.index, top25["gain"], color="#4C72B0")
axes[0].set_title("XGBoost Gain Importance (Top 25)", fontweight="bold")
axes[0].set_xlabel("Gain")
axes[0].tick_params(axis="y", labelsize=7)

# (B) Permutation Importance Top-25
top25p = perm_df.nlargest(25, "perm_mean")[::-1]
axes[1].barh(top25p.index, top25p["perm_mean"],
             xerr=top25p["perm_std"], color="#55A868",
             error_kw={"elinewidth":1,"capsize":3})
axes[1].set_title("Permutation Importance Top 25 (F1)", fontweight="bold")
axes[1].set_xlabel("Mean F1 Drop")
axes[1].tick_params(axis="y", labelsize=7)

# (C) 방향성 Top-30
top30d = dir_df.nlargest(30, "abs_diff")[::-1]
colors = ["#C44E52" if d > 0 else "#4C72B0" for d in top30d["diff"]]
axes[2].barh(top30d.index, top30d["diff"], color=colors)
axes[2].axvline(0, color="black", linewidth=0.8)
axes[2].set_title("Feature Direction (Phishing - Legit Mean)", fontweight="bold")
axes[2].set_xlabel("빨강=피싱높음 / 파랑=정상높음")
axes[2].tick_params(axis="y", labelsize=7)

plt.tight_layout()
plt.savefig(ANALYSIS_DIR / "feature_importance_chart.png", dpi=150, bbox_inches="tight")
plt.close()

# ── 요약 출력 ──────────────────────────────────────────────
print("\n" + "=" * 65)
print("📊 Top 20 피쳐 종합 랭킹")
print("=" * 65)
print(f"{'#':<3} {'Feature':<42} {'Gain':>7} {'Perm':>7} {'Direction'}")
print("-" * 65)
for i, (feat, row) in enumerate(result_df.head(20).iterrows(), 1):
    print(f"{i:<3} {feat:<42} {row['gain']:>7.1f} {row['perm_mean']:>7.4f} {row['direction']}")

low_perm = result_df[result_df["perm_mean"] < 0].index.tolist()
print(f"\n⚠️  Permutation < 0 피쳐 ({len(low_perm)}개, 제거 후보): {low_perm[:8]}")
print("\n✅ 저장 완료: analysis/shap_results.csv, feature_direction.csv, feature_importance_chart.png")
