#!/usr/bin/env python3
"""Predict phishing risk for URL(s) using the generalized URL-only model."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

import joblib
import pandas as pd
from sklearn.preprocessing import StandardScaler

from preprocessing_pipeline_new import (
    apply_outlier_handling,
    build_feature_frame,
    canonicalize_host,
    cast_feature_dtypes,
    clean_dataset,
    clean_url_value,
    extract_registrable_domain,
    get_feature_columns,
    split_and_scale,
)
from url_risk_rules import apply_rule_overrides

# DB 정책 provider (운영 정책 단일 소스)
from policy_provider import get_policy_match, policy_match_to_pipeline_result


def load_domain_list(csv_path: Path) -> set:
    """CSV 파일에서 도메인 목록을 로드한다. 'domain' 컬럼 필수."""
    if not csv_path.exists():
        return set()
    df = pd.read_csv(csv_path)
    if "domain" not in df.columns:
        return set()
    return set(df["domain"].dropna().str.lower().str.strip())


def check_lists(
    url: str,
    whitelist: set,
    blacklist: set,
    threshold: float,
) -> Optional[dict]:
    """
    한국 공공기관 suffix 패턴 확인.
    - .go.kr / .ac.kr 등 → 즉시 legitimate 반환
    - 미매칭 → None 반환 (모델로 판단)
    화이트/블랙리스트는 백엔드 DB(policy_provider.py)에서 관리.
    """
    parsed = urlparse(url)
    host = canonicalize_host(parsed.hostname or "")
    root = extract_registrable_domain(host)

    # 한국 공공/공식 suffix 패턴 화이트리스트
    KOREAN_TRUSTED_SUFFIXES = {
        "go.kr",     # 정부기관
        "or.kr",     # 비영리단체
        "ac.kr",     # 대학교
        "re.kr",     # 연구기관
    }
    if any(root.endswith(f".{suffix}") or root == suffix for suffix in KOREAN_TRUSTED_SUFFIXES):
        return {
            "input_url": url,
            "url": url,
            "base_probability": 0.0,
            "base_prediction": 0,
            "final_probability": 0.0,
            "final_prediction": 0,
            "rule_reasons": "korean_trusted_suffix",
            "model_version": "csv-list-v1",
            "label": "legitimate",
        }
    return None


def build_reference_scaler(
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


def preprocess_urls(urls: List[str], feature_columns: List[str]) -> tuple[pd.DataFrame, pd.DataFrame, List[str]]:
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


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run phishing prediction for URL(s).")
    parser.add_argument(
        "--model",
        type=Path,
        default=Path("models/lgbm_korea/model.joblib"),
        help="Path to trained model (.joblib)",
    )
    parser.add_argument(
        "--url",
        type=str,
        nargs="+",
        help="One or more URLs to check",
    )
    parser.add_argument(
        "--url-file",
        type=Path,
        default=None,
        help="Optional text file with one URL per line",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.5,
        help="Probability threshold for phishing label",
    )
    parser.add_argument(
        "--reference-csv",
        type=Path,
        default=Path("data/combined_binary_urls_new.csv"),
        help="Raw labeled CSV used to reconstruct scaler if needed",
    )
    parser.add_argument(
        "--scaler-path",
        type=Path,
        default=Path("models/lgbm_korea/scaler.joblib"),
        help="Path to scaler artifact (loaded if exists, created if missing)",
    )
    parser.add_argument(
        "--curated-legit-csv",
        type=Path,
        default=Path("data/legit_curated_urls.csv"),
        help="Trusted legitimate URL list used by rule overrides",
    )
    parser.add_argument(
        "--whitelist",
        type=Path,
        default=Path("data/whitelist.csv"),
        help="CSV with 'domain' column — matched URLs skip model and are marked legitimate",
    )
    parser.add_argument(
        "--blacklist",
        type=Path,
        default=Path("data/blacklist.csv"),
        help="CSV with 'domain' column — matched URLs skip model and are marked phishing",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    urls: List[str] = []
    if args.url:
        urls.extend(args.url)
    if args.url_file and args.url_file.exists():
        file_urls = [
            line.strip()
            for line in args.url_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        urls.extend(file_urls)
    if not urls:
        raise ValueError("Provide at least one URL via --url or --url-file.")

    # ── 화이트/블랙리스트 로딩 (CSV — 개발/테스트 fallback용) ────────────────
    whitelist = load_domain_list(args.whitelist)
    blacklist = load_domain_list(args.blacklist)

    # ── 0단계: DB 정책 조회 (운영 정책 단일 소스) ───────────────────────────
    list_results: List[dict] = []
    urls_after_policy: List[str] = []
    for url in urls:
        db_match = get_policy_match(url)
        if db_match:
            row = policy_match_to_pipeline_result(url, db_match)
            if row:
                list_results.append(row)
                continue
        urls_after_policy.append(url)

    # ── 1단계: CSV 리스트 체크 (DB 미매칭 또는 DB 비활성화 시 fallback) ──────
    urls_for_model: List[str] = []
    for url in urls_after_policy:
        hit = check_lists(url, whitelist, blacklist, args.threshold)
        if hit:
            list_results.append(hit)
        else:
            urls_for_model.append(url)

    # ── 2단계: 모델 추론 (DB + CSV 미매칭 URL만) ─────────────────────────────
    model_results: List[dict] = []
    if urls_for_model:
        model = joblib.load(args.model)
        feat_json = args.model.parent / "feature_cols.json"
        if feat_json.exists():
            with open(feat_json) as f:
                import json
                feature_columns = json.load(f)
        else:
            feature_columns = list(model.feature_names_in_)

        urls_df, x, detected_numeric_features = preprocess_urls(urls_for_model, feature_columns)
        numeric_for_scaling = [c for c in detected_numeric_features if c in x.columns]

        # scaler는 반드시 저장된 artifact에서만 로드 (reference_csv fallback 제거)
        # scaler가 없으면 명시적 오류 발생 — 서비스 중 은밀한 지연/메모리 과부하 방지
        if not args.scaler_path.exists():
            raise FileNotFoundError(
                f"Scaler artifact not found: {args.scaler_path}\n"
                "모델 학습 시 scaler를 함께 저장했는지 확인하세요 (train_xgboost.py)."
            )

        scaler: Optional[StandardScaler] = None
        need_rebuild_scaler = (
            args.model.exists()
            and args.model.stat().st_mtime > args.scaler_path.stat().st_mtime
        )
        if not need_rebuild_scaler:
            scaler_artifact = joblib.load(args.scaler_path)
            if isinstance(scaler_artifact, dict):
                scaler = scaler_artifact.get("scaler")
                numeric_for_scaling = [
                    c for c in scaler_artifact.get("numeric_features", detected_numeric_features) if c in x.columns
                ]
            elif isinstance(scaler_artifact, StandardScaler):
                scaler = scaler_artifact
        else:
            raise FileNotFoundError(
                f"Scaler artifact({args.scaler_path})가 모델({args.model})보다 오래되었습니다. "
                "재학습 후 scaler를 다시 저장하세요."
            )

        if scaler is not None and numeric_for_scaling:
            x = x.astype(float)
            x.loc[:, numeric_for_scaling] = scaler.transform(x[numeric_for_scaling])
            
        probs = model.predict_proba(x)[:, 1]
        # itertuples() 사용 — iterrows()보다 최대 10x 빠름
        rule_results = [
            apply_rule_overrides(
                input_url=row.input_url,
                normalized_url=row.url,
                probability=float(prob),
                threshold=args.threshold,
                curated_legit_csv=args.curated_legit_csv,
            )
            for row, prob in zip(urls_df.itertuples(index=False), probs)
        ]
        rule_df = pd.DataFrame(rule_results)
        rule_df["label"] = rule_df["final_prediction"].map({0: "legitimate", 1: "phishing"})
        model_results = rule_df.to_dict(orient="records")

    # ── 결과 합치기 ──────────────────────────────────────────────────────────
    result = pd.DataFrame(list_results + model_results)
    pd.set_option("display.max_colwidth", 200)
    print(result.to_string(index=False))


if __name__ == "__main__":
    main()