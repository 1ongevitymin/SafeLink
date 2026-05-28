#!/usr/bin/env python3
"""
STEP 1 (v2): Feature importance & direction analysis on v2 model (94 features)
- Model  : models/xgboost_phi_new_v2/model.joblib
- Data   : data/test_v2.csv
- Output : analysis/shap_results_v2.csv
           analysis/feature_importance_chart_v2.png
           analysis/feature_cleanup_candidates.csv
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
MODEL_PATH   = BASE / "models/xgboost_phi_new_v2/model.joblib"
SCALER_PATH  = BASE / "models/xgboost_phi_new_v2/scaler.joblib"
FEAT_JSON    = BASE / "models/xgboost_phi_new_v2/feature_cols.json"
TEST_CSV     = BASE / "data/test_v2.csv"

NEW_FEATS = ["domain_randomness", "tld_in_subdomain",
             "has_non_standard_port", "path_extension_risk"]

print("=" * 65)
print("STEP 1 (v2): Feature Importance & Direction Analysis")
print("=" * 65)

# ── Load ─────────────────────────────────────────────────────
print("\n[1/6] Loading model and data...")
model   = joblib.load(MODEL_PATH)
scaler  = joblib.load(SCALER_PATH) if SCALER_PATH.exists() else None
test_df = pd.read_csv(TEST_CSV, low_memory=False)
print(f"  Test set: {len(test_df):,} rows | target dist: {test_df['target'].value_counts().to_dict()}")

# Determine feature columns
if FEAT_JSON.exists():
    with open(FEAT_JSON) as f:
        feature_cols = json.load(f)
    numeric_cols, binary_cols = get_feature_columns(test_df)
    for feat in NEW_FEATS:
        if feat in feature_cols:
            if feat == "domain_randomness":
                if feat not in numeric_cols: numeric_cols.append(feat)
            else:
                if feat not in binary_cols: binary_cols.append(feat)
    feature_cols = [c for c in feature_cols if c in test_df.columns]
    numeric_cols = [c for c in numeric_cols if c in feature_cols]
else:
    numeric_cols, binary_cols = get_feature_columns(test_df)
    feature_cols = numeric_cols + binary_cols
    for feat in NEW_FEATS:
        if feat in test_df.columns and feat not in feature_cols:
            feature_cols.append(feat)
            if feat == "domain_randomness": numeric_cols.append(feat)
            else: binary_cols.append(feat)

X_test = test_df[feature_cols].fillna(0).copy()
y_test = test_df["target"]

X_scaled = X_test.copy()
if scaler is not None:
    try:
        X_scaled[numeric_cols] = scaler.transform(X_scaled[numeric_cols])
    except Exception as e:
        print(f"  WARNING: scaler failed ({e}), using unscaled")

print(f"  Features: {len(feature_cols)} total  (numeric={len(numeric_cols)}, binary={len(feature_cols)-len(numeric_cols)})")
print(f"  New features present: {[f for f in NEW_FEATS if f in feature_cols]}")

# ── 1. XGBoost Built-in Importance ────────────────────────────
print("\n[2/6] XGBoost built-in importance (gain/cover/weight)...")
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

print("  Top 10 (by gain):")
for feat, row in imp_df.nlargest(10, "gain").iterrows():
    tag = " [NEW]" if feat in NEW_FEATS else ""
    print(f"    {feat:<45} gain={row['gain']:.1f}{tag}")

zero_gain = imp_df[imp_df["gain"] == 0].index.tolist()
print(f"\n  WARNING: gain=0 features ({len(zero_gain)}): {zero_gain}")

# ── 2. Permutation Importance ─────────────────────────────────
print("\n[3/6] Permutation Importance (n_repeats=10, scoring=f1)...")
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

neg_perm = perm_df[perm_df["perm_mean"] < 0].index.tolist()
print(f"  WARNING: perm < 0 features ({len(neg_perm)}): {neg_perm}")

print(f"\n  New feature permutation results:")
for feat in NEW_FEATS:
    if feat in perm_df.index:
        row = perm_df.loc[feat]
        print(f"    {feat:<38} mean={row['perm_mean']:+.4f} +/-{row['perm_std']:.4f}")

# ── 3. Direction Analysis ─────────────────────────────────────
print("\n[4/6] Direction analysis (legit vs phishing mean)...")
legit_mean = test_df[test_df["target"] == 0][feature_cols].mean()
phish_mean = test_df[test_df["target"] == 1][feature_cols].mean()
dir_df = pd.DataFrame({"legit_mean": legit_mean, "phish_mean": phish_mean})
dir_df["diff"]      = dir_df["phish_mean"] - dir_df["legit_mean"]
dir_df["direction"] = dir_df["diff"].apply(
    lambda x: "Phishing_higher" if x > 0.01 else ("Legit_higher" if x < -0.01 else "Similar")
)
dir_df["abs_diff"] = dir_df["diff"].abs()

print(f"\n  New feature directions:")
for feat in NEW_FEATS:
    if feat in dir_df.index:
        row = dir_df.loc[feat]
        print(f"    {feat:<38} legit={row['legit_mean']:.4f}  phish={row['phish_mean']:.4f}  {row['direction']}")

# ── 4. Merge & Save ───────────────────────────────────────────
print("\n[5/6] Merging results and saving...")
result_df = imp_df[["gain","cover","weight","xgb_composite"]].join(
    perm_df[["perm_mean","perm_std","perm_norm"]]
).join(dir_df[["legit_mean","phish_mean","diff","direction","abs_diff"]])
result_df["final_rank"] = (
    result_df["xgb_composite"].fillna(0) * 0.5 +
    result_df["perm_norm"].fillna(0) * 0.5
)
result_df["is_new_feat"] = result_df.index.isin(NEW_FEATS)
result_df = result_df.sort_values("final_rank", ascending=False)
result_df.index.name = "feature"
result_df.to_csv(ANALYSIS_DIR / "shap_results_v2.csv")
dir_df.sort_values("abs_diff", ascending=False).to_csv(ANALYSIS_DIR / "feature_direction_v2.csv")

# Build cleanup candidates
sat_pairs = [
    ("path_length",  "path_length_sat"),
    ("equal_count",  "equal_count_sat"),
    ("slash_count",  "slash_count_sat"),
    ("path_depth",   "path_depth_sat"),
    ("num_params",   "num_params_sat"),
    ("query_length", "query_length_sat"),
]
cat1 = set(zero_gain)
cat2 = set(neg_perm)
redundant = []
for a, b in sat_pairs:
    if a in result_df.index and b in result_df.index:
        score_a = result_df.loc[a,"gain"] + max(result_df.loc[a,"perm_mean"], 0)
        score_b = result_df.loc[b,"gain"] + max(result_df.loc[b,"perm_mean"], 0)
        weaker  = a if score_a < score_b else b
        stronger = b if weaker == a else a
        if weaker not in cat1 and weaker not in cat2:
            redundant.append({"feature": weaker, "pair": stronger,
                               "reason": f"Redundant sat-pair (keep: {stronger})"})

cleanup_rows = (
    [{"feature": f, "category": "gain=0 (unused)",
      "perm_mean": perm_df.loc[f,"perm_mean"] if f in perm_df.index else 0,
      "gain": 0} for f in sorted(cat1)]
  + [{"feature": f, "category": "perm<0 (hurts perf)",
      "perm_mean": perm_df.loc[f,"perm_mean"] if f in perm_df.index else 0,
      "gain": imp_df.loc[f,"gain"] if f in imp_df.index else 0}
     for f in sorted(cat2 - cat1)]
  + [{"feature": r["feature"], "category": r["reason"],
      "perm_mean": perm_df.loc[r["feature"],"perm_mean"] if r["feature"] in perm_df.index else 0,
      "gain": imp_df.loc[r["feature"],"gain"] if r["feature"] in imp_df.index else 0}
     for r in redundant]
)
cleanup_df = pd.DataFrame(cleanup_rows)
cleanup_df.to_csv(ANALYSIS_DIR / "feature_cleanup_candidates.csv", index=False)

print(f"  gain=0     : {len(cat1)} features")
print(f"  perm<0     : {len(cat2 - cat1)} features (excl. gain=0)")
print(f"  Redundant  : {len(redundant)} features")
print(f"  Total candidates: {len(cleanup_df)}")

# ── 5. Visualization (English only) ───────────────────────────
print("\n[6/6] Generating charts...")
fig, axes = plt.subplots(1, 3, figsize=(26, 11))
fig.suptitle("Feature Importance & Direction Analysis — v2 Model (94 features)",
             fontsize=13, fontweight="bold")

# (A) XGBoost Gain Top-30
top30_gain = imp_df.nlargest(30, "gain")[::-1]
bar_colors_a = ["#E05C5C" if f in NEW_FEATS else "#4C72B0" for f in top30_gain.index]
axes[0].barh(top30_gain.index, top30_gain["gain"], color=bar_colors_a)
axes[0].set_title("XGBoost Gain Importance (Top 30)\nRed = New Features", fontweight="bold")
axes[0].set_xlabel("Gain")
axes[0].tick_params(axis="y", labelsize=7)

# (B) Permutation Importance Top-30
top30_perm = perm_df.nlargest(30, "perm_mean")[::-1]
bar_colors_b = ["#E05C5C" if f in NEW_FEATS else "#55A868" for f in top30_perm.index]
axes[1].barh(top30_perm.index, top30_perm["perm_mean"],
             xerr=top30_perm["perm_std"], color=bar_colors_b,
             error_kw={"elinewidth": 1, "capsize": 2})
axes[1].set_title("Permutation Importance (Top 30, F1)\nRed = New Features", fontweight="bold")
axes[1].set_xlabel("Mean F1 Drop")
axes[1].tick_params(axis="y", labelsize=7)

# (C) Cleanup candidates
if len(cleanup_df) > 0:
    cat_color_map = {
        "gain=0 (unused)":   "#AAAAAA",
        "perm<0 (hurts perf)": "#F4A460",
    }
    cleanup_sorted = cleanup_df.sort_values("gain", ascending=True)
    bar_colors_c = []
    for _, row in cleanup_sorted.iterrows():
        if row["category"] == "gain=0 (unused)":
            bar_colors_c.append("#AAAAAA")
        elif row["category"] == "perm<0 (hurts perf)":
            bar_colors_c.append("#F4A460")
        else:
            bar_colors_c.append("#9370DB")
    axes[2].barh(cleanup_sorted["feature"], cleanup_sorted["gain"].clip(lower=0.1),
                 color=bar_colors_c, alpha=0.85)
    axes[2].set_title("Removal Candidates\nGray=gain0  Orange=perm<0  Purple=redundant",
                      fontweight="bold")
    axes[2].set_xlabel("Gain (symlog scale)")
    axes[2].set_xscale("symlog")
    axes[2].tick_params(axis="y", labelsize=7)
else:
    axes[2].text(0.5, 0.5, "No removal candidates", ha="center", va="center", fontsize=12)

plt.tight_layout()
plt.savefig(ANALYSIS_DIR / "feature_importance_chart_v2.png", dpi=150, bbox_inches="tight")
plt.close()
print("  Saved: feature_importance_chart_v2.png")

# ── Summary ───────────────────────────────────────────────────
print("\n" + "=" * 68)
print("Top 20 Feature Ranking (v2 model)")
print("=" * 68)
print(f"{'#':<3} {'Feature':<42} {'Gain':>7} {'Perm':>8} {'Direction':<18} {'New?'}")
print("-" * 68)
for i, (feat, row) in enumerate(result_df.head(20).iterrows(), 1):
    new_tag = " [NEW]" if feat in NEW_FEATS else ""
    print(f"{i:<3} {feat:<42} {row['gain']:>7.1f} {row['perm_mean']:>8.4f}  {row['direction']:<17}{new_tag}")

print("\n" + "=" * 68)
print("Removal Candidates Summary")
print("=" * 68)
for _, row in cleanup_df.iterrows():
    print(f"  [{row['category']:<25}] {row['feature']:<40} gain={row['gain']:.1f}  perm={row['perm_mean']:.4f}")

print(f"\nSaved:")
print(f"  analysis/shap_results_v2.csv")
print(f"  analysis/feature_direction_v2.csv")
print(f"  analysis/feature_cleanup_candidates.csv")
print(f"  analysis/feature_importance_chart_v2.png")
print("\nDone!")
