#!/usr/bin/env python3
"""Reusable preprocessing pipeline for PhishTank URL phishing detection."""

from __future__ import annotations

import argparse
import html
import logging
import math
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


LOGGER = logging.getLogger("preprocessing_pipeline")
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
SUSPICIOUS_WORDS_BASIC = ("login", "verify", "secure", "account")
KEYWORD_FLAGS_ADVANCED = ("login", "verify", "secure", "account", "update", "password")


def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)s | %(message)s",
    )


def infer_url_column(df: pd.DataFrame, explicit_column: Optional[str] = None) -> str:
    if explicit_column and explicit_column in df.columns:
        return explicit_column
    candidates = ["url", "URL", "link", "raw_url"]
    for col in candidates:
        if col in df.columns:
            return col
    raise ValueError("Unable to find URL column. Please provide --url-column.")


def infer_target_column(df: pd.DataFrame, explicit_column: Optional[str] = None) -> Optional[str]:
    if explicit_column:
        return explicit_column if explicit_column in df.columns else None
    candidates = ["label", "target", "class", "is_phishing", "y"]
    for col in candidates:
        if col in df.columns:
            return col
    return None


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def split_subdomain(domain: str) -> str:
    if not domain:
        return ""
    parts = domain.split(".")
    if len(parts) <= 2:
        return ""
    return ".".join(parts[:-2])


def normalize_single_url(url_value: object) -> str:
    """Decode entities, normalize spacing/case, and normalize percent encoding."""
    if pd.isna(url_value):
        return ""

    url = html.unescape(str(url_value)).strip()
    if not url:
        return ""

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = unquote(parsed.path or "")
    query = unquote(parsed.query or "")
    fragment = unquote(parsed.fragment or "")

    # Recompose to keep normalized components while preserving URL structure.
    normalized = f"{scheme}://{netloc}{path}"
    if query:
        normalized += f"?{query}"
    if fragment:
        normalized += f"#{fragment}"

    # Fallback for malformed URLs without scheme/netloc.
    return normalized.lower() if scheme or netloc else url.lower()


def parse_url_components(url: str) -> Dict[str, str]:
    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    return {
        "scheme": (parsed.scheme or "").lower(),
        "domain": domain,
        "subdomain": split_subdomain(domain),
        "path": parsed.path or "",
        "query": parsed.query or "",
        "fragment": parsed.fragment or "",
    }


def build_url_features(df: pd.DataFrame, url_col: str) -> pd.DataFrame:
    working = df.copy()

    parsed_components = working[url_col].map(parse_url_components).apply(pd.Series)
    working = pd.concat([working, parsed_components], axis=1)

    url_text = working[url_col].fillna("")
    domain = working["domain"].fillna("")
    path = working["path"].fillna("")
    query = working["query"].fillna("")
    fragment = working["fragment"].fillna("")

    working["url_length"] = url_text.str.len()
    working["dot_count"] = url_text.str.count(r"\.")
    working["dash_count"] = url_text.str.count(r"-")
    working["underscore_count"] = url_text.str.count(r"_")
    working["slash_count"] = url_text.str.count(r"/")
    working["question_mark_count"] = url_text.str.count(r"\?")
    working["equal_sign_count"] = url_text.str.count(r"=")
    working["ampersand_count"] = url_text.str.count(r"&")
    working["hash_count"] = url_text.str.count(r"#")

    working["domain_length"] = domain.str.len()
    working["subdomain_length"] = working["subdomain"].str.len()
    working["subdomain_count"] = working["subdomain"].map(lambda x: 0 if not x else x.count(".") + 1)
    working["path_length"] = path.str.len()
    working["path_depth"] = path.map(lambda x: 0 if not x else len([seg for seg in x.split("/") if seg]))
    working["query_length"] = query.str.len()
    working["fragment_length"] = fragment.str.len()
    working["num_subdomains"] = working["subdomain_count"]

    working["digit_count"] = url_text.str.count(r"\d")
    working["letter_count"] = url_text.str.count(r"[a-zA-Z]")
    working["special_count"] = url_text.str.count(r"[^a-zA-Z0-9]")
    working["uppercase_count"] = url_text.str.count(r"[A-Z]")
    working["unique_char_count"] = url_text.map(lambda x: len(set(x)))

    safe_length = working["url_length"].replace(0, np.nan)
    working["digit_ratio"] = (working["digit_count"] / safe_length).fillna(0.0)
    working["uppercase_ratio"] = (working["uppercase_count"] / safe_length).fillna(0.0)
    working["special_char_ratio"] = (working["special_count"] / safe_length).fillna(0.0)
    working["letter_ratio"] = (working["letter_count"] / safe_length).fillna(0.0)
    working["url_entropy"] = url_text.map(shannon_entropy)
    working["entropy"] = working["url_entropy"]

    working["query_param_count"] = query.map(lambda q: len(parse_qs(q, keep_blank_values=True)))
    working["num_parameters"] = query.map(
        lambda q: len([part for part in q.split("&") if part]) if q else 0
    )
    working["has_https"] = (working["scheme"] == "https").astype(np.int8)
    working["https_in_domain"] = domain.str.contains("https", regex=False).astype(np.int8)
    working["has_ip_address"] = domain.map(lambda d: bool(IPV4_RE.match(d))).astype(np.int8)
    working["tld_length"] = domain.map(
        lambda d: 0 if (not d or IPV4_RE.match(d) or "." not in d) else len(d.split(".")[-1])
    )

    working["query_flag"] = query.ne("").astype(np.int8)
    working["fragment_flag"] = fragment.ne("").astype(np.int8)
    working["ip_domain_flag"] = working["has_ip_address"]
    working["at_symbol_flag"] = url_text.str.contains("@", regex=False).astype(np.int8)
    working["dash_in_domain_flag"] = domain.str.contains("-", regex=False).astype(np.int8)
    url_lower = url_text.str.lower()
    for kw in KEYWORD_FLAGS_ADVANCED:
        working[f"{kw}_flag"] = url_lower.str.contains(kw, regex=False).astype(np.int8)
    basic_pattern = "|".join(map(re.escape, SUSPICIOUS_WORDS_BASIC))
    working["has_suspicious_word"] = url_lower.str.contains(basic_pattern, regex=True).astype(np.int8)

    return working


def clean_dataset(df: pd.DataFrame, url_col: str) -> pd.DataFrame:
    original_count = len(df)
    working = df.copy()

    working[url_col] = working[url_col].astype("string")
    missing_before = int(working[url_col].isna().sum() + working[url_col].eq("").sum())
    working[url_col] = working[url_col].fillna("").map(normalize_single_url)
    working = working[working[url_col].ne("")].copy()

    dedup_before = len(working)
    working = working.drop_duplicates(subset=[url_col], keep="first").copy()

    LOGGER.info("Cleaning complete | rows: %d -> %d", original_count, len(working))
    LOGGER.info("Missing/empty URLs handled: %d", missing_before)
    LOGGER.info("Duplicate URLs removed: %d", dedup_before - len(working))

    return working


def get_feature_columns(df: pd.DataFrame) -> Tuple[List[str], List[str]]:
    numeric_features = [
        "url_length",
        "dot_count",
        "dash_count",
        "underscore_count",
        "slash_count",
        "question_mark_count",
        "equal_sign_count",
        "ampersand_count",
        "hash_count",
        "domain_length",
        "subdomain_length",
        "subdomain_count",
        "path_length",
        "path_depth",
        "query_length",
        "fragment_length",
        "tld_length",
        "num_subdomains",
        "digit_count",
        "letter_count",
        "uppercase_count",
        "special_count",
        "unique_char_count",
        "digit_ratio",
        "uppercase_ratio",
        "special_char_ratio",
        "letter_ratio",
        "entropy",
        "url_entropy",
        "query_param_count",
        "num_parameters",
    ]
    binary_features = [
        "has_https",
        "https_in_domain",
        "has_ip_address",
        "has_suspicious_word",
        "login_flag",
        "verify_flag",
        "secure_flag",
        "account_flag",
        "update_flag",
        "password_flag",
        "query_flag",
        "fragment_flag",
        "ip_domain_flag",
        "at_symbol_flag",
        "dash_in_domain_flag",
    ]

    numeric_features = [c for c in numeric_features if c in df.columns]
    binary_features = [c for c in binary_features if c in df.columns]
    return numeric_features, binary_features


def apply_outlier_handling(
    df: pd.DataFrame,
    strategy: str = "filter",
    threshold: Optional[float] = None,
) -> Tuple[pd.DataFrame, float, int]:
    if "url_length" not in df.columns:
        return df, float("nan"), 0

    working = df.copy()
    lengths = working["url_length"].astype(float)

    if threshold is None:
        q1 = lengths.quantile(0.25)
        q3 = lengths.quantile(0.75)
        iqr = q3 - q1
        robust_threshold = q3 + 1.5 * iqr
        pct_threshold = lengths.quantile(0.995)
        threshold = float(max(robust_threshold, pct_threshold))

    if strategy == "none":
        return working, float(threshold), 0

    if strategy == "clip":
        before = working["url_length"].copy()
        working["url_length"] = working["url_length"].clip(upper=threshold)
        impacted = int((before > threshold).sum())
        return working, float(threshold), impacted

    if strategy == "filter":
        before_n = len(working)
        working = working[working["url_length"] <= threshold].copy()
        removed = before_n - len(working)
        return working, float(threshold), int(removed)

    raise ValueError(f"Unsupported outlier strategy: {strategy}")


def cast_feature_dtypes(df: pd.DataFrame, numeric_features: List[str], binary_features: List[str]) -> pd.DataFrame:
    working = df.copy()
    for col in numeric_features:
        working[col] = pd.to_numeric(working[col], errors="coerce").fillna(0.0).astype("float64")
    for col in binary_features:
        working[col] = pd.to_numeric(working[col], errors="coerce").fillna(0).astype("int8")
    return working


def split_and_scale(
    df: pd.DataFrame,
    feature_cols: List[str],
    numeric_features: List[str],
    target_col: Optional[str],
    test_size: float,
    random_state: int,
) -> Tuple[pd.DataFrame, pd.DataFrame, StandardScaler]:
    cols = feature_cols + ([target_col] if target_col else [])
    model_df = df[cols].copy()

    stratify = None
    if target_col and model_df[target_col].nunique(dropna=True) > 1:
        class_counts = model_df[target_col].value_counts(dropna=False)
        if int(class_counts.min()) >= 2:
            stratify = model_df[target_col]
        else:
            LOGGER.warning(
                "Stratified split skipped: least populated class has %d sample(s).",
                int(class_counts.min()),
            )

    try:
        train_df, test_df = train_test_split(
            model_df,
            test_size=test_size,
            random_state=random_state,
            stratify=stratify,
        )
    except ValueError as exc:
        if stratify is None:
            raise
        LOGGER.warning("Stratified split failed (%s). Falling back to non-stratified split.", exc)
        train_df, test_df = train_test_split(
            model_df,
            test_size=test_size,
            random_state=random_state,
            stratify=None,
        )

    scaler = StandardScaler()
    if numeric_features:
        train_df.loc[:, numeric_features] = scaler.fit_transform(train_df[numeric_features])
        test_df.loc[:, numeric_features] = scaler.transform(test_df[numeric_features])

    return train_df, test_df, scaler


def run_pipeline(
    input_csv: Path,
    output_dir: Path,
    url_column: Optional[str] = None,
    target_column: Optional[str] = None,
    outlier_strategy: str = "filter",
    outlier_threshold: Optional[float] = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> Dict[str, Path]:
    LOGGER.info("Loading data from %s", input_csv)
    df = pd.read_csv(input_csv)

    url_col = infer_url_column(df, url_column)
    original_target_col = infer_target_column(df, target_column)
    target_col = "target"
    LOGGER.info("URL column: %s | Original target column: %s", url_col, original_target_col)

    cleaned = clean_dataset(df, url_col)
    if original_target_col and original_target_col in cleaned.columns:
        raw_target = pd.to_numeric(cleaned[original_target_col], errors="coerce")
        binary_mask = raw_target.isin([0, 1])
        if bool(binary_mask.all()):
            cleaned[target_col] = raw_target.astype("int8")
            LOGGER.info("Using existing binary target from column: %s", original_target_col)
        else:
            cleaned[target_col] = 1
            LOGGER.warning(
                "Non-binary target detected in column '%s'; overriding with target=1 for all rows.",
                original_target_col,
            )
    else:
        # PhishTank-only fallback: all rows are phishing.
        cleaned[target_col] = 1
        LOGGER.info("No target column found; using target=1 for all rows.")
    featured = build_url_features(cleaned, url_col)

    numeric_features, binary_features = get_feature_columns(featured)
    featured = cast_feature_dtypes(featured, numeric_features, binary_features)

    featured, used_threshold, impacted = apply_outlier_handling(
        featured,
        strategy=outlier_strategy,
        threshold=outlier_threshold,
    )
    LOGGER.info(
        "Outlier handling | strategy=%s threshold=%.2f impacted_rows=%d remaining_rows=%d",
        outlier_strategy,
        used_threshold,
        impacted,
        len(featured),
    )

    feature_cols = numeric_features + binary_features

    train_df, test_df, _ = split_and_scale(
        featured,
        feature_cols=feature_cols,
        numeric_features=numeric_features,
        target_col=target_col,
        test_size=test_size,
        random_state=random_state,
    )

    processed = pd.concat(
        [train_df.assign(split="train"), test_df.assign(split="test")],
        axis=0,
    ).sort_index()

    output_dir.mkdir(parents=True, exist_ok=True)
    processed_path = output_dir / "processed_phishtank.csv"
    train_path = output_dir / "train.csv"
    test_path = output_dir / "test.csv"

    processed.to_csv(processed_path, index=False)
    train_df.to_csv(train_path, index=False)
    test_df.to_csv(test_path, index=False)

    LOGGER.info("Saved processed dataset to %s", processed_path)
    LOGGER.info("Saved train split to %s", train_path)
    LOGGER.info("Saved test split to %s", test_path)

    LOGGER.info("Summary")
    LOGGER.info("Total rows (processed): %d", len(processed))
    LOGGER.info("Train rows: %d | Test rows: %d", len(train_df), len(test_df))
    LOGGER.info("Numeric features (%d): %s", len(numeric_features), ", ".join(numeric_features))
    LOGGER.info("Binary features (%d): %s", len(binary_features), ", ".join(binary_features))

    return {
        "processed": processed_path,
        "train": train_path,
        "test": test_path,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="PhishTank preprocessing pipeline")
    parser.add_argument("--input", type=Path, default=Path("data/phishtank.csv"), help="Input CSV path")
    parser.add_argument("--output-dir", type=Path, default=Path("."), help="Output directory")
    parser.add_argument("--url-column", type=str, default=None, help="URL column name")
    parser.add_argument("--target-column", type=str, default=None, help="Target column name")
    parser.add_argument(
        "--outlier-strategy",
        choices=["none", "clip", "filter"],
        default="filter",
        help="How to handle URL length outliers",
    )
    parser.add_argument(
        "--outlier-threshold",
        type=float,
        default=None,
        help="Optional explicit outlier threshold for url_length",
    )
    parser.add_argument("--test-size", type=float, default=0.2, help="Test split size")
    parser.add_argument("--random-state", type=int, default=42, help="Random seed")
    parser.add_argument("--log-level", type=str, default="INFO", help="Logging level")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    setup_logging(args.log_level)
    run_pipeline(
        input_csv=args.input,
        output_dir=args.output_dir,
        url_column=args.url_column,
        target_column=args.target_column,
        outlier_strategy=args.outlier_strategy,
        outlier_threshold=args.outlier_threshold,
        test_size=args.test_size,
        random_state=args.random_state,
    )


if __name__ == "__main__":
    main()
