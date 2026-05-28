#!/usr/bin/env python3
"""Build binary phishing-vs-legitimate dataset and run preprocessing pipeline."""

from __future__ import annotations

import argparse
import io
import logging
import zipfile
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import urlopen

import pandas as pd

from preprocessing_pipeline import run_pipeline, setup_logging

LOGGER = logging.getLogger("build_binary_dataset")


def download_tranco(limit: int, output_csv: Path, source_url: str) -> pd.DataFrame:
    LOGGER.info("Downloading Tranco list: %s", source_url)
    with urlopen(source_url, timeout=60) as response:
        payload = response.read()

    if source_url.lower().endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            inner_names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
            if not inner_names:
                raise ValueError("No CSV file found inside Tranco ZIP")
            with zf.open(inner_names[0]) as f:
                tranco = pd.read_csv(f, names=["rank", "domain"], header=None)
    else:
        tranco = pd.read_csv(io.BytesIO(payload), names=["rank", "domain"], header=None)

    tranco = tranco.dropna(subset=["domain"]).copy()
    tranco["domain"] = tranco["domain"].astype(str).str.strip().str.lower()
    tranco = tranco[tranco["domain"].ne("")].drop_duplicates(subset=["domain"]).head(limit)

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    tranco.to_csv(output_csv, index=False)
    LOGGER.info("Saved Tranco domains to %s (%d rows)", output_csv, len(tranco))
    return tranco


def _extract_domain(url: str) -> str:
    parsed = urlparse(url)
    return (parsed.hostname or "").lower()


def build_binary_dataset(
    phish_csv: Path,
    output_csv: Path,
    tranco_csv: Path,
    legit_count: int | None,
    url_column: str,
    random_state: int,
) -> Path:
    phish_df = pd.read_csv(phish_csv)
    if url_column not in phish_df.columns:
        raise ValueError(f"URL column '{url_column}' not found in {phish_csv}")

    phish_urls = phish_df[[url_column]].copy()
    phish_urls[url_column] = phish_urls[url_column].astype(str).str.strip()
    phish_urls = phish_urls[phish_urls[url_column].ne("")].drop_duplicates(subset=[url_column]).copy()
    phish_urls["target"] = 1
    phish_domains = set(phish_urls[url_column].map(_extract_domain))

    tranco_df = pd.read_csv(tranco_csv)
    if "domain" not in tranco_df.columns:
        raise ValueError(f"Expected 'domain' column in {tranco_csv}")

    legit_df = tranco_df[["domain"]].copy()
    legit_df["domain"] = legit_df["domain"].astype(str).str.strip().str.lower()
    legit_df = legit_df[legit_df["domain"].ne("")].drop_duplicates(subset=["domain"]).copy()
    legit_df = legit_df[~legit_df["domain"].isin(phish_domains)].copy()
    legit_df[url_column] = "https://" + legit_df["domain"]

    if legit_count is None:
        legit_count = len(phish_urls)
    if len(legit_df) < legit_count:
        raise ValueError(
            f"Not enough legitimate domains after filtering ({len(legit_df)} available, {legit_count} requested)."
        )

    legit_df = legit_df.sample(n=legit_count, random_state=random_state).copy()
    legit_df["target"] = 0
    legit_urls = legit_df[[url_column, "target"]]

    combined = pd.concat([phish_urls[[url_column, "target"]], legit_urls], ignore_index=True)
    combined = combined.sample(frac=1.0, random_state=random_state).reset_index(drop=True)

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    combined.to_csv(output_csv, index=False)

    LOGGER.info("Binary dataset saved to %s", output_csv)
    LOGGER.info("Phishing rows: %d", int((combined["target"] == 1).sum()))
    LOGGER.info("Legitimate rows: %d", int((combined["target"] == 0).sum()))

    return output_csv


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build binary dataset with Tranco + PhishTank")
    parser.add_argument("--phish-csv", type=Path, default=Path("data/phishtank.csv"))
    parser.add_argument("--url-column", type=str, default="url")
    parser.add_argument("--tranco-url", type=str, default="https://tranco-list.eu/top-1m.csv.zip")
    parser.add_argument("--tranco-limit", type=int, default=200000)
    parser.add_argument("--tranco-csv", type=Path, default=Path("data/tranco_top.csv"))
    parser.add_argument("--combined-csv", type=Path, default=Path("data/combined_binary_urls.csv"))
    parser.add_argument("--legit-count", type=int, default=None, help="Default: match phishing count")
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--outlier-strategy", choices=["none", "clip", "filter"], default="filter")
    parser.add_argument("--outlier-threshold", type=float, default=None)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--log-level", type=str, default="INFO")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    setup_logging(args.log_level)

    download_tranco(limit=args.tranco_limit, output_csv=args.tranco_csv, source_url=args.tranco_url)
    combined_csv = build_binary_dataset(
        phish_csv=args.phish_csv,
        output_csv=args.combined_csv,
        tranco_csv=args.tranco_csv,
        legit_count=args.legit_count,
        url_column=args.url_column,
        random_state=args.random_state,
    )

    run_pipeline(
        input_csv=combined_csv,
        output_dir=args.output_dir,
        url_column=args.url_column,
        target_column="target",
        outlier_strategy=args.outlier_strategy,
        outlier_threshold=args.outlier_threshold,
        test_size=args.test_size,
        random_state=args.random_state,
    )


if __name__ == "__main__":
    main()
