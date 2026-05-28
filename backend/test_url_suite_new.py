#!/usr/bin/env python3
"""Run generalized evaluation against the newer source-driven phishing model."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, fbeta_score, precision_score, recall_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from preprocessing_pipeline_new import (
    apply_outlier_handling,
    build_feature_frame,
    cast_feature_dtypes,
    clean_dataset,
    clean_url_value,
    get_feature_columns,
    split_and_scale,
)
from url_risk_rules import apply_rule_overrides


def parse_thresholds(raw: Optional[str], start: float, end: float, step: float) -> List[float]:
    if raw:
        values = []
        for item in raw.split(","):
            item = item.strip()
            if not item:
                continue
            value = float(item)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"Threshold must be within [0, 1], got {value}")
            values.append(round(value, 2))
        if not values:
            raise ValueError("Provide at least one threshold")
        return sorted(set(values))

    if not (0 < start < 1 and 0 < end < 1):
        raise ValueError("threshold-start/end must be inside (0,1)")
    if start > end:
        raise ValueError("threshold-start must be <= threshold-end")
    if step <= 0:
        raise ValueError("threshold-step must be > 0")

    values = np.arange(start, end + step / 2.0, step)
    return [round(float(v), 2) for v in values]


def compute_metrics(y_true: pd.Series, y_prob: pd.Series, y_pred: pd.Series, threshold: float, mode: str) -> dict:
    return {
        "mode": mode,
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "f2": float(fbeta_score(y_true, y_pred, beta=2, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "tn": int(((y_true == 0) & (y_pred == 0)).sum()),
        "fp": int(((y_true == 0) & (y_pred == 1)).sum()),
        "fn": int(((y_true == 1) & (y_pred == 0)).sum()),
        "tp": int(((y_true == 1) & (y_pred == 1)).sum()),
    }


def pick_recommended_threshold(metrics_df: pd.DataFrame, mode: str, recall_target: float) -> tuple[pd.Series, str]:
    scope = metrics_df[metrics_df["mode"] == mode].copy()
    candidates = scope[scope["recall"] >= recall_target]
    if not candidates.empty:
        row = candidates.sort_values(["f2", "precision", "recall"], ascending=[False, False, False]).iloc[0]
        return row, f"max_f2_with_recall_at_least_{recall_target:.2f}"
    row = scope.sort_values(["f2", "recall", "precision"], ascending=[False, False, False]).iloc[0]
    return row, f"fallback_max_f2_no_threshold_meets_recall_{recall_target:.2f}"


def category_error_report(eval_df: pd.DataFrame, pred_col: str, mode: str) -> pd.DataFrame:
    frame = eval_df.copy()
    y_true = frame["expected"].astype(int)
    y_pred = frame[pred_col].astype(int)
    grouped = frame.groupby("category", dropna=False)
    rows = []
    for category, part in grouped:
        idx = part.index
        t = y_true.loc[idx]
        p = y_pred.loc[idx]
        rows.append(
            {
                "mode": mode,
                "category": category,
                "count": int(len(part)),
                "errors": int((t != p).sum()),
                "fn": int(((t == 1) & (p == 0)).sum()),
                "fp": int(((t == 0) & (p == 1)).sum()),
            }
        )
    return pd.DataFrame(rows).sort_values(["mode", "errors", "fn"], ascending=[True, False, False]).reset_index(drop=True)


def collect_fn_examples(eval_df: pd.DataFrame, pred_col: str, mode: str, top_n: int) -> pd.DataFrame:
    frame = eval_df[(eval_df["expected"].astype(int) == 1) & (eval_df[pred_col].astype(int) == 0)].copy()
    if frame.empty:
        return pd.DataFrame(columns=["mode", "category", "input_url", "base_probability", "phishing_probability", "rule_reasons"])
    frame = frame.sort_values(["category", "phishing_probability"], ascending=[True, False])
    rows = (
        frame.groupby("category", dropna=False)
        .head(top_n)[["category", "input_url", "base_probability", "phishing_probability", "rule_reasons"]]
        .copy()
    )
    rows.insert(0, "mode", mode)
    return rows.reset_index(drop=True)


def load_cases(input_csv: Path, url_file: Optional[Path]) -> pd.DataFrame:
    rows = []
    if input_csv.exists():
        csv_df = pd.read_csv(input_csv)
        if "url" not in csv_df.columns:
            raise ValueError("Input CSV must contain a 'url' column.")
        if "expected" not in csv_df.columns:
            csv_df["expected"] = None
        if "category" not in csv_df.columns:
            csv_df["category"] = "uncategorized"
        rows.extend(csv_df[["category", "url", "expected"]].to_dict(orient="records"))

    if url_file and url_file.exists():
        rows.extend(
            {"category": "adhoc", "url": line.strip(), "expected": None}
            for line in url_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )

    if not rows:
        raise ValueError("No test cases found.")

    df = pd.DataFrame(rows)
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].ne("")].copy()
    df["category"] = df["category"].fillna("uncategorized")
    df["expected"] = pd.to_numeric(df["expected"], errors="coerce")
    return df.reset_index(drop=True)


def build_reference_scaler_new(
    reference_csv: Path,
    outlier_strategy: str = "none",
    outlier_threshold: Optional[float] = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[StandardScaler, List[str], List[str]]:
    df = pd.read_csv(reference_csv)
    cleaned = clean_dataset(df, "url", "target")
    featured = build_feature_frame(cleaned, "url")
    numeric_features, binary_features = get_feature_columns(featured)
    featured = cast_feature_dtypes(featured, numeric_features, binary_features)
    featured, _, _ = apply_outlier_handling(
        featured,
        strategy=outlier_strategy,
        threshold=outlier_threshold,
    )
    feature_cols = numeric_features + binary_features
    _, _, scaler = split_and_scale(
        featured,
        feature_cols=feature_cols,
        numeric_features=numeric_features,
        target_col="target",
        test_size=test_size,
        random_state=random_state,
    )
    return scaler, numeric_features, feature_cols


def preprocess_urls_new(urls: List[str], feature_columns: List[str]) -> tuple[pd.DataFrame, pd.DataFrame, List[str]]:
    raw_df = pd.DataFrame({"input_url": urls})
    raw_df["url"] = raw_df["input_url"].map(clean_url_value)
    featured = raw_df.dropna(subset=["url"]).copy()
    featured = build_feature_frame(featured, "url")
    numeric_features, binary_features = get_feature_columns(featured)
    featured = cast_feature_dtypes(featured, numeric_features, binary_features)

    for col in feature_columns:
        if col not in featured.columns:
            featured[col] = 0
    x = featured[feature_columns].copy()
    return featured[["input_url", "url"]].copy(), x, numeric_features


def load_scaler(
    model_path: Path,
    scaler_path: Path,
    reference_csv: Path,
    processed_with_split_csv: Optional[Path] = None,
) -> tuple[Optional[StandardScaler], List[str]]:
    if scaler_path.exists() and model_path.exists() and model_path.stat().st_mtime <= scaler_path.stat().st_mtime:
        artifact = joblib.load(scaler_path)
        if isinstance(artifact, dict):
            return artifact.get("scaler"), artifact.get("numeric_features", [])
        if isinstance(artifact, StandardScaler):
            return artifact, []

    if processed_with_split_csv and processed_with_split_csv.exists():
        processed_df = pd.read_csv(processed_with_split_csv)
        if {"split", "target"}.issubset(processed_df.columns):
            numeric_features, _ = get_feature_columns(processed_df)
            train_part = processed_df[processed_df["split"] == "train"].copy()
            numeric_features = [c for c in numeric_features if c in train_part.columns]
            if not train_part.empty and numeric_features:
                scaler = StandardScaler()
                scaler.fit(train_part[numeric_features])
                scaler_path.parent.mkdir(parents=True, exist_ok=True)
                joblib.dump({"scaler": scaler, "numeric_features": numeric_features}, scaler_path)
                return scaler, numeric_features

    if reference_csv.exists():
        scaler, numeric_features, _ = build_reference_scaler_new(reference_csv=reference_csv)
        scaler_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"scaler": scaler, "numeric_features": numeric_features}, scaler_path)
        return scaler, numeric_features

    return None, []


def main() -> None:
    parser = argparse.ArgumentParser(description="Generalized evaluation for the new phishing model.")
    parser.add_argument("--model", type=Path, default=Path("models/xgboost_phi_new/model.joblib"))
    parser.add_argument("--scaler-path", type=Path, default=Path("models/xgboost_phi_new/scaler.joblib"))
    parser.add_argument("--reference-csv", type=Path, default=Path("data/combined_binary_urls_new.csv"))
    parser.add_argument("--processed-with-split-csv", type=Path, default=Path("processed_dataset_new.csv"))
    parser.add_argument("--curated-legit-csv", type=Path, default=Path("data/legit_curated_urls.csv"))
    parser.add_argument("--input-csv", type=Path, default=Path("data/eval_urls_new.csv"))
    parser.add_argument("--url-file", type=Path, default=None)
    parser.add_argument("--thresholds", type=str, default=None, help="Comma-separated thresholds. If omitted, use start/end/step.")
    parser.add_argument("--threshold-start", type=float, default=0.10)
    parser.add_argument("--threshold-end", type=float, default=0.90)
    parser.add_argument("--threshold-step", type=float, default=0.05)
    parser.add_argument("--recall-target", type=float, default=0.90)
    parser.add_argument("--top-fn-per-category", type=int, default=3)
    parser.add_argument("--save-csv", type=Path, default=Path("outputs/eval_urls_new_results.csv"))
    parser.add_argument("--save-metrics-csv", type=Path, default=Path("outputs/eval_urls_new_threshold_metrics.csv"))
    parser.add_argument("--save-category-errors-csv", type=Path, default=Path("outputs/eval_urls_new_category_errors.csv"))
    parser.add_argument("--save-fn-examples-csv", type=Path, default=Path("outputs/eval_urls_new_fn_examples.csv"))
    parser.add_argument("--save-summary-json", type=Path, default=Path("outputs/eval_urls_new_summary.json"))
    args = parser.parse_args()

    thresholds = parse_thresholds(args.thresholds, args.threshold_start, args.threshold_end, args.threshold_step)
    case_df = load_cases(args.input_csv, args.url_file)

    model = joblib.load(args.model)
    feat_json = args.model.parent / "feature_cols.json"
    if feat_json.exists():
        with open(feat_json) as f:
            feature_cols = json.load(f)
    else:
        feature_cols = list(model.feature_names_in_)

    url_df, x, detected_numeric = preprocess_urls_new(case_df["url"].tolist(), feature_cols)
    merged = url_df.merge(case_df, left_on="input_url", right_on="url", how="left", suffixes=("", "_original"))
    merged = merged.drop(columns=["url_original"], errors="ignore")

    scaler, scaler_numeric = load_scaler(
        args.model,
        args.scaler_path,
        args.reference_csv,
        processed_with_split_csv=args.processed_with_split_csv,
    )
    numeric_for_scaling = [c for c in (scaler_numeric or detected_numeric) if c in x.columns]
    if scaler is not None and numeric_for_scaling:
        x = x.astype(float)
        x.loc[:, numeric_for_scaling] = scaler.transform(x[numeric_for_scaling])

    probs = model.predict_proba(x)[:, 1]
    rule_rows = [
        apply_rule_overrides(
            input_url=row["input_url"],
            normalized_url=row["url"],
            probability=float(prob),
            threshold=min(thresholds),
            curated_legit_csv=args.curated_legit_csv,
        )
        for (_, row), prob in zip(merged.iterrows(), probs)
    ]
    rule_df = pd.DataFrame(rule_rows)
    merged["base_probability"] = rule_df["base_probability"]
    merged["phishing_probability"] = rule_df["final_probability"]
    merged["rule_reasons"] = rule_df["rule_reasons"]

    for threshold in thresholds:
        base_pred_col = f"base_pred_{threshold:.2f}"
        final_pred_col = f"final_pred_{threshold:.2f}"
        merged[base_pred_col] = (merged["base_probability"] >= threshold).astype(int)
        merged[final_pred_col] = (merged["phishing_probability"] >= threshold).astype(int)

    pd.set_option("display.max_colwidth", 180)
    display_cols = [
        "category",
        "input_url",
        "url",
        "expected",
        "base_probability",
        "phishing_probability",
        "rule_reasons",
    ] + [f"base_pred_{threshold:.2f}" for threshold in thresholds] + [f"final_pred_{threshold:.2f}" for threshold in thresholds]
    print("\n=== Detailed Results ===")
    print(merged[display_cols].head(40).to_string(index=False))
    if len(merged) > 40:
        print(f"... truncated {len(merged) - 40} rows in console (full rows are saved to CSV).")

    eval_df = merged[merged["expected"].notna()].copy()
    metrics_rows = []
    if not eval_df.empty:
        y_true = eval_df["expected"].astype(int)
        print("\n=== Metrics By Threshold (base vs final) ===")
        for threshold in thresholds:
            base_pred_col = f"base_pred_{threshold:.2f}"
            final_pred_col = f"final_pred_{threshold:.2f}"
            base_metrics = compute_metrics(
                y_true=y_true,
                y_prob=eval_df["base_probability"].astype(float),
                y_pred=eval_df[base_pred_col].astype(int),
                threshold=threshold,
                mode="base",
            )
            final_metrics = compute_metrics(
                y_true=y_true,
                y_prob=eval_df["phishing_probability"].astype(float),
                y_pred=eval_df[final_pred_col].astype(int),
                threshold=threshold,
                mode="final",
            )
            metrics_rows.extend([base_metrics, final_metrics])
            print(
                f"threshold={threshold:.2f} "
                f"base(recall={base_metrics['recall']:.4f}, precision={base_metrics['precision']:.4f}, f2={base_metrics['f2']:.4f}) "
                f"final(recall={final_metrics['recall']:.4f}, precision={final_metrics['precision']:.4f}, f2={final_metrics['f2']:.4f})"
            )

    metrics_df = pd.DataFrame(metrics_rows)
    if not metrics_df.empty:
        rec_base_row, rec_base_reason = pick_recommended_threshold(metrics_df, mode="base", recall_target=args.recall_target)
        rec_final_row, rec_final_reason = pick_recommended_threshold(metrics_df, mode="final", recall_target=args.recall_target)

        rec_base_threshold = float(rec_base_row["threshold"])
        rec_final_threshold = float(rec_final_row["threshold"])
        rec_base_pred_col = f"base_pred_{rec_base_threshold:.2f}"
        rec_final_pred_col = f"final_pred_{rec_final_threshold:.2f}"

        category_errors = pd.concat(
            [
                category_error_report(eval_df, pred_col=rec_base_pred_col, mode="base"),
                category_error_report(eval_df, pred_col=rec_final_pred_col, mode="final"),
            ],
            ignore_index=True,
        )
        fn_examples = pd.concat(
            [
                collect_fn_examples(eval_df, pred_col=rec_base_pred_col, mode="base", top_n=args.top_fn_per_category),
                collect_fn_examples(eval_df, pred_col=rec_final_pred_col, mode="final", top_n=args.top_fn_per_category),
            ],
            ignore_index=True,
        )

        print("\n=== Recommended Thresholds ===")
        print(
            f"base: threshold={rec_base_threshold:.2f} reason={rec_base_reason} "
            f"precision={rec_base_row['precision']:.4f} recall={rec_base_row['recall']:.4f} f2={rec_base_row['f2']:.4f}"
        )
        print(
            f"final: threshold={rec_final_threshold:.2f} reason={rec_final_reason} "
            f"precision={rec_final_row['precision']:.4f} recall={rec_final_row['recall']:.4f} f2={rec_final_row['f2']:.4f}"
        )

        print("\n=== Category Errors At Recommended Thresholds ===")
        print(category_errors.to_string(index=False))

        if args.save_metrics_csv:
            args.save_metrics_csv.parent.mkdir(parents=True, exist_ok=True)
            metrics_df.to_csv(args.save_metrics_csv, index=False)
            print(f"\nSaved threshold metrics to: {args.save_metrics_csv}")
        if args.save_category_errors_csv:
            args.save_category_errors_csv.parent.mkdir(parents=True, exist_ok=True)
            category_errors.to_csv(args.save_category_errors_csv, index=False)
            print(f"Saved category errors to: {args.save_category_errors_csv}")
        if args.save_fn_examples_csv:
            args.save_fn_examples_csv.parent.mkdir(parents=True, exist_ok=True)
            fn_examples.to_csv(args.save_fn_examples_csv, index=False)
            print(f"Saved FN examples to: {args.save_fn_examples_csv}")
        if args.save_summary_json:
            args.save_summary_json.parent.mkdir(parents=True, exist_ok=True)
            with args.save_summary_json.open("w", encoding="utf-8") as f:
                json.dump(
                    {
                        "base_recommended_threshold": rec_base_threshold,
                        "base_recommended_reason": rec_base_reason,
                        "base_metrics": rec_base_row.to_dict(),
                        "final_recommended_threshold": rec_final_threshold,
                        "final_recommended_reason": rec_final_reason,
                        "final_metrics": rec_final_row.to_dict(),
                    },
                    f,
                    ensure_ascii=True,
                    indent=2,
                )
            print(f"Saved summary to: {args.save_summary_json}")

    if args.save_csv:
        args.save_csv.parent.mkdir(parents=True, exist_ok=True)
        merged.to_csv(args.save_csv, index=False)
        print(f"\nSaved detailed results to: {args.save_csv}")


if __name__ == "__main__":
    main()
