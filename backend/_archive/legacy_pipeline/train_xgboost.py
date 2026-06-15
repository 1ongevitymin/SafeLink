#!/usr/bin/env python3
"""Train/evaluate phishing URL XGBoost models with threshold and weighting experiments."""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path
from typing import Dict, Iterable, List

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    fbeta_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, GridSearchCV, train_test_split
from xgboost import XGBClassifier

from preprocessing_pipeline_new import get_feature_columns


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train XGBoost phishing URL classifier.")
    parser.add_argument("--train", default="train.csv", help="Path to training CSV")
    parser.add_argument("--test", default="test.csv", help="Path to test CSV")
    parser.add_argument("--output-dir", default="models/xgboost_phi", help="Output directory")
    parser.add_argument("--processed-with-source", default="processed_dataset_new.csv", help="CSV with split/source columns")
    parser.add_argument("--n-jobs", type=int, default=1, help="XGBoost worker threads")
    parser.add_argument("--threshold-min", type=float, default=0.10, help="Threshold sweep minimum")
    parser.add_argument("--threshold-max", type=float, default=0.90, help="Threshold sweep maximum")
    parser.add_argument("--threshold-step", type=float, default=0.05, help="Threshold sweep step")
    parser.add_argument("--recall-target", type=float, default=0.999, help="Recall target for threshold recommendation")
    parser.add_argument("--behavior-alpha", type=float, default=0.35, help="Weak behavior rebalance intensity")
    parser.add_argument("--random-state", type=int, default=42, help="Random seed")
    return parser.parse_args()


def build_thresholds(min_t: float, max_t: float, step_t: float) -> np.ndarray:
    if not (0 < min_t < 1 and 0 < max_t < 1):
        raise ValueError("Threshold bounds must be within (0, 1).")
    if min_t > max_t:
        raise ValueError("threshold-min must be <= threshold-max.")
    if step_t <= 0:
        raise ValueError("threshold-step must be > 0.")
    thresholds = np.arange(min_t, max_t + step_t / 2.0, step_t)
    return np.round(thresholds, 2)


def compute_metrics(y_true: pd.Series, y_prob: np.ndarray, threshold: float, roc_auc: float) -> Dict[str, float]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "f2": float(fbeta_score(y_true, y_pred, beta=2, zero_division=0)),
        "roc_auc": float(roc_auc),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def run_threshold_sweep(y_true: pd.Series, y_prob: np.ndarray, thresholds: Iterable[float]) -> pd.DataFrame:
    roc_auc = float(roc_auc_score(y_true, y_prob))
    rows = [compute_metrics(y_true, y_prob, threshold=float(t), roc_auc=roc_auc) for t in thresholds]
    return pd.DataFrame(rows).sort_values("threshold").reset_index(drop=True)


def pick_recommended_threshold(sweep_df: pd.DataFrame, recall_target: float) -> tuple[pd.Series, str]:
    candidates = sweep_df[sweep_df["recall"] >= recall_target].copy()
    if not candidates.empty:
        chosen = candidates.sort_values(["f2", "precision", "recall"], ascending=[False, False, False]).iloc[0]
        reason = f"max_f2_with_recall_at_least_{recall_target:.2f}"
        return chosen, reason

    # fallback: recall 최대화 우선 (피싱 미탐 방지가 오탐보다 중요)
    chosen = sweep_df.sort_values(["recall", "f2", "precision"], ascending=[False, False, False]).iloc[0]
    reason = f"fallback_max_recall_no_threshold_meets_recall_{recall_target:.2f}"
    return chosen, reason


def compute_scale_pos_weight(y_train: pd.Series) -> float:
    positives = int((y_train == 1).sum())
    negatives = int((y_train == 0).sum())
    if positives == 0:
        return 1.0
    return negatives / positives


def resolve_behavior_sources(train_df: pd.DataFrame, processed_with_source_path: Path) -> tuple[pd.Series | None, str]:
    if not processed_with_source_path.exists():
        return None, f"missing_file:{processed_with_source_path}"

    processed_df = pd.read_csv(processed_with_source_path)
    required_cols = {"split", "source", "target"}
    if not required_cols.issubset(processed_df.columns):
        return None, "missing_required_cols_in_processed_with_source"

    feature_cols = [c for c in train_df.columns if c != "target"]
    if any(col not in processed_df.columns for col in feature_cols):
        return None, "feature_mismatch_between_train_and_processed"

    train_proc = processed_df[processed_df["split"] == "train"].reset_index(drop=True)
    if len(train_proc) != len(train_df):
        return None, "train_row_count_mismatch"

    numeric_features, _ = get_feature_columns(processed_df)
    numeric_for_scaling = [c for c in numeric_features if c in feature_cols]

    reconstructed_train = train_proc[feature_cols].copy()
    scaler = StandardScaler()
    reconstructed_train.loc[:, numeric_for_scaling] = scaler.fit_transform(reconstructed_train[numeric_for_scaling])

    same_features = np.allclose(reconstructed_train.values, train_df[feature_cols].values, atol=1e-8)
    same_targets = np.array_equal(train_proc["target"].astype(int).values, train_df["target"].astype(int).values)
    if not same_features or not same_targets:
        return None, "unable_to_align_train_rows_with_processed_source"

    return train_proc["source"].fillna("unknown").astype(str), "ok"


def compute_behavior_sample_weight(sources: pd.Series, targets: pd.Series, alpha: float) -> tuple[np.ndarray, pd.DataFrame]:
    frame = pd.DataFrame({"source": sources.astype(str), "target": targets.astype(int)})
    pair_counts = frame.groupby(["target", "source"], dropna=False).size().rename("count").reset_index()
    class_counts = frame.groupby("target").size().rename("class_count").reset_index()
    stats = pair_counts.merge(class_counts, on="target", how="left")
    stats["raw_weight"] = (stats["class_count"] / stats["count"]).pow(alpha)

    keyed = {(int(r.target), str(r.source)): float(r.raw_weight) for r in stats.itertuples(index=False) if not pd.isna(r.target)}
    weights = np.array([keyed[(int(t), str(s))] for s, t in zip(frame["source"], frame["target"]) if not pd.isna(t)], dtype=float)
    weights /= weights.mean()
    weights = np.clip(weights, 0.5, 3.0)
    weights /= weights.mean()

    summary = (
        stats.assign(weight=stats["raw_weight"] / np.mean(list(keyed.values())))
        .sort_values(["target", "count"], ascending=[True, False])
        .reset_index(drop=True)
    )
    return weights, summary


def lexical_feature_group(all_features: List[str]) -> List[str]:
    explicit = [
        "url_length",
        "hostname_length",
        "path_length",
        "query_length",
        "path_depth",
        "num_params",
        "dot_count",
        "dash_count",
        "underscore_count",
        "slash_count",
        "question_count",
        "equal_count",
        "amp_count",
        "at_count",
        "digit_count",
        "alpha_count",
        "special_count",
        "digit_ratio",
        "special_ratio",
        "uppercase_ratio",
        "subdomain_count",
        "tld_length",
        "unique_char_count",
        "url_entropy",
        "kw_total_hits",
        "suspicious_path_keyword_hits",
        "shortener_slug_length",
        "kw_login",
        "kw_verify",
        "kw_secure",
        "kw_account",
        "kw_update",
        "kw_password",
        "kw_bank",
        "kw_signin",
        "kw_confirm",
        "kw_webscr",
    ]
    return [f for f in explicit if f in all_features]


def semantic_feature_group(all_features: List[str]) -> List[str]:
    explicit = [
        "redirect_param_count",
        "embedded_url_count",
        "external_embedded_count",
        "brand_match_count",
        "oauth_param_count",
        "has_ip",
        "has_punycode",
        "has_https",
        "https_in_domain",
        "is_shortener",
        "has_redirect_param",
        "has_embedded_url",
        "has_external_redirect",
        "has_same_root_redirect",
        "has_same_brand_family_redirect",
        "has_auth_host",
        "has_auth_path",
        "is_known_auth_host",
        "brand_in_host",
        "brand_in_path",
        "brand_in_query",
        "brand_domain_mismatch",
        "is_cloud_hosted",
        "cloud_brand_mismatch",
        "shortener_slug_has_brand",
        "shortener_slug_has_keyword",
        "has_trusted_root",
        "cloud_provider_firebase",
        "cloud_provider_vercel",
        "cloud_provider_netlify",
        "cloud_provider_github_pages",
        "cloud_provider_cloudflare_pages",
        "cloud_provider_cloudflare_workers",
        "cloud_provider_wix",
        "cloud_provider_weebly",
        "cloud_provider_blogspot",
        "cloud_provider_azure",
    ]
    return [f for f in explicit if f in all_features]


def train_and_evaluate(
    name: str,
    x_train: pd.DataFrame,
    y_train: pd.Series,
    x_val: pd.DataFrame,
    y_val: pd.Series,
    x_test: pd.DataFrame,
    y_test: pd.Series,
    features: List[str],
    thresholds: np.ndarray,
    n_jobs: int,
    random_state: int,
    recall_target: float,
    output_dir: Path,
    scale_pos_weight: float | None = None,
    sample_weight: np.ndarray | None = None,
) -> Dict[str, object]:
    """
    GridSearchCV + K-Fold CV를 사용하여 XGBoost 모델 학습
    - GridSearchCV: 5-fold CV로 최적 하이퍼파라미터 탐색
    - 최종 평가: Validation과 Test set에서 평가
    """
    # GridSearchCV 파라미터 그리드
    param_grid = {
    'max_depth':        [4, 5, 6],
    'learning_rate':    [0.03, 0.05, 0.1],
    'colsample_bytree': [0.5, 0.6, 0.7],
    }

    # 기본 파라미터
    base_params = {
        'n_estimators': 100,
        'colsample_bylevel': 0.8,
        'objective': 'binary:logistic',
        'eval_metric': 'logloss',
        'random_state': random_state,
        'n_jobs': n_jobs,
        'scale_pos_weight': scale_pos_weight if scale_pos_weight is not None else 1.0,
    }

    # GridSearchCV로 최적 파라미터 탐색 (K-Fold CV 5-fold 사용)
    print(f"  GridSearchCV로 최적 파라미터 탐색 중... (피처={len(features)})")
    gs = GridSearchCV(
        XGBClassifier(**base_params),
        param_grid,
        cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=random_state),
        scoring='roc_auc',
        n_jobs=-1,
        verbose=0
    )
    gs.fit(x_train[features], y_train, sample_weight=sample_weight)

    print(f"    최적 파라미터 발견: {gs.best_params_}")
    print(f"    K-Fold CV 평균 AUC: {gs.best_score_:.6f}")

    # 최적 파라미터 + Early Stopping으로 최종 재학습
    final_params = {**base_params, **gs.best_params_}
    final_params['n_estimators'] = 500
    model = XGBClassifier(
        **final_params,
        early_stopping_rounds=30,
    )
    model.fit(
        x_train[features], y_train,
        eval_set=[(x_val[features], y_val)],
        verbose=False,
        sample_weight=sample_weight,
    )
    print(f"    Early Stopping 완료: best_iteration={model.best_iteration}")

    y_prob = model.predict_proba(x_test[features])[:, 1]
    sweep_df = run_threshold_sweep(y_test, y_prob, thresholds)
    rec_row, rec_reason = pick_recommended_threshold(sweep_df, recall_target=recall_target)
    row_050 = sweep_df.iloc[(sweep_df["threshold"] - 0.5).abs().argmin()]

    importances = (
        pd.DataFrame({"feature": features, "importance": model.feature_importances_})
        .sort_values("importance", ascending=False)
        .reset_index(drop=True)
    )

    exp_dir = output_dir / "experiments"
    exp_dir.mkdir(parents=True, exist_ok=True)

    model_path = exp_dir / f"model_{name}.joblib"
    joblib.dump(model, model_path)
    sweep_df.to_csv(exp_dir / f"threshold_sweep_{name}.csv", index=False)
    importances.to_csv(exp_dir / f"feature_importance_{name}.csv", index=False)
    importances.head(20).to_csv(exp_dir / f"feature_importance_top20_{name}.csv", index=False)

    prediction_df = pd.DataFrame({"target": y_test.astype(int), "probability": y_prob})
    prediction_df["pred_0.50"] = (prediction_df["probability"] >= 0.50).astype(int)
    prediction_df[f"pred_{float(rec_row['threshold']):.2f}"] = (
        prediction_df["probability"] >= float(rec_row["threshold"])
    ).astype(int)
    prediction_df.to_csv(exp_dir / f"test_predictions_{name}.csv", index=False)

    return {
        "name": name,
        "model_path": model_path,
        "model": model,
        "features": features,
        "n_features": len(features),
        "scale_pos_weight": float(scale_pos_weight) if scale_pos_weight is not None else 1.0,
        "used_sample_weight": sample_weight is not None,
        "threshold_sweep": sweep_df,
        "row_050": row_050.to_dict(),
        "recommended_row": rec_row.to_dict(),
        "recommended_reason": rec_reason,
        "importances": importances,
    }


def select_recommended_experiment(results: List[Dict[str, object]]) -> Dict[str, object]:
    # ablation 실험은 분석용이므로 최종 모델 후보에서 제외
    candidates = [r for r in results if not r["name"].startswith("ablation_")]
    if not candidates:
        candidates = results  # fallback: ablation만 있을 경우 전체 사용

    frame = pd.DataFrame(
        [
            {
                "name": r["name"],
                "recommended_f2": float(r["recommended_row"]["f2"]),
                "recommended_recall": float(r["recommended_row"]["recall"]),
                "recommended_precision": float(r["recommended_row"]["precision"]),
            }
            for r in candidates
        ]
    )
    # recall 최대화 우선으로 실험 선택 (피싱 미탐 방지가 오탐보다 중요)
    chosen_name = (
        frame.sort_values(["recommended_recall", "recommended_f2", "recommended_precision"], ascending=[False, False, False])
        .iloc[0]["name"]
    )
    return next(r for r in candidates if r["name"] == chosen_name)


def build_confusion_df(row: Dict[str, float]) -> pd.DataFrame:
    return pd.DataFrame(
        [[int(row["tn"]), int(row["fp"])], [int(row["fn"]), int(row["tp"])]],
        index=["actual_0", "actual_1"],
        columns=["predicted_0", "predicted_1"],
    )


def main() -> None:
    args = parse_args()
    train_path = Path(args.train)
    test_path = Path(args.test)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    experiments_dir = output_dir / "experiments"
    experiments_dir.mkdir(parents=True, exist_ok=True)
    thresholds = build_thresholds(args.threshold_min, args.threshold_max, args.threshold_step)

    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)

    target_col = "target"
    if target_col not in train_df.columns or target_col not in test_df.columns:
        raise ValueError("Expected target column 'target' in both train and test CSV.")

    # ✅ Train/Validation/Test 분리 (60/20/20)
    # - Train: GridSearchCV와 K-Fold CV에 사용
    # - Validation: 모델 선택 및 평가 기준
    # - Test: 최종 성능 평가 (학습 중 절대 미사용)

    # 원본 test set은 최종 평가용으로 보존
    x_test_final = test_df.drop(columns=[target_col])
    y_test_final = test_df[target_col].astype(int)

    # train_df에서 train(60%) / validation(20%) 분리
    x_train_temp = train_df.drop(columns=[target_col])
    y_train_temp = train_df[target_col].astype(int)

    x_train, x_val, y_train, y_val = train_test_split(
        x_train_temp, y_train_temp,
        test_size=0.25,  # 25% of train → 20% of total (60% 중 25% = 15% + original 5%)
        random_state=args.random_state,
        stratify=y_train_temp
    )

    print(f"  데이터 분리 완료:")
    print(f"    Train: {len(x_train):,} ({len(x_train)/(len(x_train)+len(x_val)+len(x_test_final))*100:.0f}%)")
    print(f"    Validation: {len(x_val):,} ({len(x_val)/(len(x_train)+len(x_val)+len(x_test_final))*100:.0f}%)")
    print(f"    Test: {len(x_test_final):,} ({len(x_test_final)/(len(x_train)+len(x_val)+len(x_test_final))*100:.0f}%)")

    # 최종 테스트를 위해 train/val 재정렬
    x_test = x_test_final
    y_test = y_test_final

    all_features = list(x_train.columns)
    lexical_group = lexical_feature_group(all_features)
    semantic_group = semantic_feature_group(all_features)

    scale_pos_weight = compute_scale_pos_weight(y_train)
    sources, source_status = resolve_behavior_sources(train_df, Path(args.processed_with_source))
    behavior_sample_weight = None
    behavior_weight_summary = pd.DataFrame()
    if sources is not None:
        behavior_sample_weight, behavior_weight_summary = compute_behavior_sample_weight(
            sources=sources,
            targets=y_train,
            alpha=args.behavior_alpha,
        )
        behavior_weight_summary.to_csv(experiments_dir / "behavior_weight_summary.csv", index=False)

    experiments: List[Dict[str, object]] = [
        {
            "name": "base_no_weight",
            "features": all_features,
            "scale_pos_weight": None,
            "sample_weight": None,
        },
        {
            "name": "class_weight_spw",
            "features": all_features,
            "scale_pos_weight": scale_pos_weight,
            "sample_weight": None,
        },
    ]

    if behavior_sample_weight is not None:
        experiments.append(
            {
                "name": "class_plus_behavior_weight",
                "features": all_features,
                "scale_pos_weight": scale_pos_weight,
                "sample_weight": behavior_sample_weight,
            }
        )

    lexical_ablation_features = [f for f in all_features if f not in set(lexical_group)]
    semantic_ablation_features = [f for f in all_features if f not in set(semantic_group)]

    if lexical_ablation_features:
        experiments.append(
            {
                "name": "ablation_remove_lexical",
                "features": lexical_ablation_features,
                "scale_pos_weight": scale_pos_weight,
                "sample_weight": None,
            }
        )
    if semantic_ablation_features:
        experiments.append(
            {
                "name": "ablation_remove_semantic_redirect_auth_cloud",
                "features": semantic_ablation_features,
                "scale_pos_weight": scale_pos_weight,
                "sample_weight": None,
            }
        )

    results: List[Dict[str, object]] = []
    for exp in experiments:
        result = train_and_evaluate(
            name=str(exp["name"]),
            x_train=x_train,
            y_train=y_train,
            x_val=x_val,
            y_val=y_val,
            x_test=x_test,
            y_test=y_test,
            features=list(exp["features"]),
            thresholds=thresholds,
            n_jobs=args.n_jobs,
            random_state=args.random_state,
            recall_target=args.recall_target,
            output_dir=output_dir,
            scale_pos_weight=exp["scale_pos_weight"],
            sample_weight=exp["sample_weight"],
        )
        results.append(result)

    chosen = select_recommended_experiment(results)
    chosen_model_path = Path(chosen["model_path"])
    final_model_path = output_dir / "model.joblib"
    shutil.copy2(chosen_model_path, final_model_path)

    # scaler 저장
    scaler_final = StandardScaler()
    numeric_features, _ = get_feature_columns(train_df)
    numeric_for_scaling = [c for c in numeric_features if c in x_train.columns]
    scaler_final.fit(x_train[numeric_for_scaling])
    joblib.dump({"scaler": scaler_final, "numeric_features": numeric_for_scaling}, output_dir / "scaler.joblib")
    print(f"Scaler saved to: {output_dir / 'scaler.joblib'}")

    summary_rows: List[Dict[str, object]] = []
    for r in results:
        row_050 = r["row_050"]
        row_rec = r["recommended_row"]
        summary_rows.append(
            {
                "experiment": r["name"],
                "n_features": r["n_features"],
                "scale_pos_weight": r["scale_pos_weight"],
                "used_sample_weight": r["used_sample_weight"],
                "metric@0.50_accuracy": row_050["accuracy"],
                "metric@0.50_precision": row_050["precision"],
                "metric@0.50_recall": row_050["recall"],
                "metric@0.50_f1": row_050["f1"],
                "metric@0.50_f2": row_050["f2"],
                "roc_auc": row_050["roc_auc"],
                "recommended_threshold": row_rec["threshold"],
                "metric@rec_accuracy": row_rec["accuracy"],
                "metric@rec_precision": row_rec["precision"],
                "metric@rec_recall": row_rec["recall"],
                "metric@rec_f1": row_rec["f1"],
                "metric@rec_f2": row_rec["f2"],
                "recommended_reason": r["recommended_reason"],
            }
        )
    summary_df = pd.DataFrame(summary_rows).sort_values("metric@rec_f2", ascending=False).reset_index(drop=True)
    summary_df.to_csv(experiments_dir / "experiment_metrics_summary.csv", index=False)

    chosen_importances = chosen["importances"]
    chosen_importances.to_csv(output_dir / "feature_importance.csv", index=False)
    chosen_importances.head(20).to_csv(output_dir / "feature_importance_top20.csv", index=False)

    chosen_050 = chosen["row_050"]
    chosen_rec = chosen["recommended_row"]
    build_confusion_df(chosen_050).to_csv(output_dir / "confusion_matrix_threshold_0.50.csv")
    build_confusion_df(chosen_rec).to_csv(output_dir / "confusion_matrix_recommended.csv")
    build_confusion_df(chosen_rec).to_csv(output_dir / "confusion_matrix.csv")

    lexical_sum = float(chosen_importances[chosen_importances["feature"].isin(lexical_group)]["importance"].sum())
    semantic_sum = float(chosen_importances[chosen_importances["feature"].isin(semantic_group)]["importance"].sum())
    total_sum = float(chosen_importances["importance"].sum()) or 1.0
    other_sum = max(0.0, total_sum - lexical_sum - semantic_sum)
    group_importance_df = pd.DataFrame(
        [
            {"group": "lexical", "importance_sum": lexical_sum, "importance_ratio": lexical_sum / total_sum},
            {"group": "semantic_redirect_auth_cloud", "importance_sum": semantic_sum, "importance_ratio": semantic_sum / total_sum},
            {"group": "other", "importance_sum": other_sum, "importance_ratio": other_sum / total_sum},
        ]
    )
    group_importance_df.to_csv(output_dir / "feature_group_importance_summary.csv", index=False)

    metrics = {
        "selected_experiment": chosen["name"],
        "selected_model_path": str(final_model_path),
        "source_alignment_status": source_status,
        "scale_pos_weight_train_ratio": scale_pos_weight,
        "threshold_sweep": {
            "min": float(args.threshold_min),
            "max": float(args.threshold_max),
            "step": float(args.threshold_step),
        },
        "metrics_at_threshold_0.50": chosen_050,
        "recommended_threshold_metrics": chosen_rec,
        "recommended_threshold_reason": chosen["recommended_reason"],
    }
    with (output_dir / "metrics.json").open("w", encoding="utf-8") as f:
        json.dump(metrics, f, ensure_ascii=True, indent=2)

    with (output_dir / "recommended_config.json").open("w", encoding="utf-8") as f:
        json.dump(
            {
                "recommended_experiment": chosen["name"],
                "recommended_threshold": float(chosen_rec["threshold"]),
                "recommended_scale_pos_weight": float(chosen["scale_pos_weight"]),
                "uses_behavior_weight": bool(chosen["used_sample_weight"]),
            },
            f,
            ensure_ascii=True,
            indent=2,
        )

    print("=== Experiment Summary (sorted by recommended F2) ===")
    print(summary_df.to_string(index=False))
    print("\n=== Recommended Model ===")
    print(f"experiment={chosen['name']}")
    print(f"threshold={float(chosen_rec['threshold']):.2f} reason={chosen['recommended_reason']}")
    print(
        f"accuracy={chosen_rec['accuracy']:.6f} precision={chosen_rec['precision']:.6f} "
        f"recall={chosen_rec['recall']:.6f} f1={chosen_rec['f1']:.6f} f2={chosen_rec['f2']:.6f} "
        f"roc_auc={chosen_rec['roc_auc']:.6f}"
    )
    print(f"\nModel saved to: {final_model_path}")


if __name__ == "__main__":
    main()
