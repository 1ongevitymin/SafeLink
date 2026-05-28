#!/usr/bin/env python3
"""
safety_score.py
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from domain_similarity import check_domain_similarity
from predict_url import (
    check_lists,
    load_domain_list,
    preprocess_urls,
)
from url_risk_rules import apply_rule_overrides
from policy_provider import get_policy_match, policy_match_to_pipeline_result

import joblib
import pandas as pd
from sklearn.preprocessing import StandardScaler


SCORE_SAFE = 80
SCORE_CAUTION = 50
SCORE_WARNING = 20

LEVEL_SAFE = "SAFE"
LEVEL_CAUTION = "CAUTION"
LEVEL_WARNING = "WARNING"
LEVEL_DANGER = "DANGER"

RULE_PENALTY: Dict[str, float] = {
    "blacklist_match": 100.0,
    "brand_domain_mismatch": 55.0,
    "external_redirect_target": 50.0,
    "suspicious_host_keyword_cluster": 40.0,
    "trusted_host_embedded_external": 35.0,
    "cloud_brand_mismatch": 30.0,
}

RULE_BONUS: Dict[str, float] = {
    "whitelist_match": 100.0,
    "official_brand_domain": 20.0,
    "trusted_auth_same_brand_redirect": 15.0,
    "trusted_cross_brand_redirect": 10.0,
    "trusted_oauth_provider_redirect": 10.0,
    "trusted_auth_host": 10.0,
    "trusted_auth_same_site_redirect": 10.0,
    "cloud_docs_pattern_cap": 10.0,
    "trusted_host_soft_cap": 5.0,
}

LOOKALIKE_PENALTY: Dict[str, float] = {
    "lookalike": 40.0,
    "brand_token_in_sld": 35.0,
    "subdomain_hiding": 30.0,
}

PROB_WEIGHT = 0.70
RULE_WEIGHT = 0.20
LOOKALIKE_WEIGHT = 0.10


@dataclass
class SafetyScoreResult:
    url: str
    safety_score: int
    level: str
    final_probability: float
    base_probability: float
    rule_reasons: List[str]
    is_lookalike: bool
    lookalike_brand: str
    lookalike_similarity: float
    lookalike_reason: str
    score_breakdown: Dict
    label: str
    applied_penalties: List[str] = field(default_factory=list)
    applied_bonuses: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "url": self.url,
            "safety_score": self.safety_score,
            "level": self.level,
            "label": self.label,
            "final_probability": round(self.final_probability, 4),
            "base_probability": round(self.base_probability, 4),
            "rule_reasons": ",".join(self.rule_reasons),
            "is_lookalike": self.is_lookalike,
            "lookalike_brand": self.lookalike_brand,
            "lookalike_similarity": round(self.lookalike_similarity, 4),
            "lookalike_reason": self.lookalike_reason,
            "applied_penalties": ",".join(self.applied_penalties),
            "applied_bonuses": ",".join(self.applied_bonuses),
            "score_breakdown": json.dumps(self.score_breakdown, ensure_ascii=False),
        }


def _score_to_level(score: int) -> str:
    if score >= SCORE_SAFE:
        return LEVEL_SAFE
    if score >= SCORE_CAUTION:
        return LEVEL_CAUTION
    if score >= SCORE_WARNING:
        return LEVEL_WARNING
    return LEVEL_DANGER


def _level_to_label(level: str, is_lookalike: bool) -> str:
    if level == LEVEL_SAFE:
        return "legitimate"
    if level == LEVEL_DANGER:
        return "phishing"
    if level == LEVEL_WARNING:
        return "phishing" if is_lookalike else "caution"
    return "caution"


def compute_safety_score(
    url: str = "",
    final_probability: float = 0.0,
    base_probability: float = 0.0,
    rule_reasons: str = "",
    lookalike_result: Optional[Dict] = None,
) -> SafetyScoreResult:
    reasons = [r.strip() for r in rule_reasons.split(",") if r.strip()]
    lookalike = lookalike_result or {}

    if "blacklist_match" in reasons:
        return SafetyScoreResult(
            url=url,
            safety_score=0,
            level=LEVEL_DANGER,
            final_probability=1.0,
            base_probability=base_probability,
            rule_reasons=reasons,
            is_lookalike=False,
            lookalike_brand="",
            lookalike_similarity=0.0,
            lookalike_reason="",
            score_breakdown={"instant": "blacklist_match"},
            label="phishing",
            applied_penalties=["blacklist_match"],
        )

    if "whitelist_match" in reasons:
        return SafetyScoreResult(
            url=url,
            safety_score=100,
            level=LEVEL_SAFE,
            final_probability=0.0,
            base_probability=base_probability,
            rule_reasons=reasons,
            is_lookalike=False,
            lookalike_brand="",
            lookalike_similarity=0.0,
            lookalike_reason="",
            score_breakdown={"instant": "whitelist_match"},
            label="legitimate",
            applied_bonuses=["whitelist_match"],
        )

    prob_score = (1.0 - final_probability) ** 1.5 * 100.0

    total_penalty = 0.0
    total_bonus = 0.0
    applied_penalties: List[str] = []
    applied_bonuses: List[str] = []

    for reason in reasons:
        reason_key = reason.split(":")[0]
        if reason_key in RULE_PENALTY:
            total_penalty += RULE_PENALTY[reason_key]
            applied_penalties.append(reason_key)
        if reason_key in RULE_BONUS:
            total_bonus += RULE_BONUS[reason_key]
            applied_bonuses.append(reason_key)

    is_lookalike = bool(lookalike.get("is_lookalike", False))
    lookalike_brand = str(lookalike.get("top_brand", ""))
    lookalike_similarity = float(lookalike.get("top_similarity", 0.0))
    lookalike_reason_raw = str(lookalike.get("risk_reason", ""))
    lookalike_penalty = 0.0

    if is_lookalike:
        risk_reason_prefix = lookalike_reason_raw.split(":")[0]
        base_penalty = LOOKALIKE_PENALTY.get(risk_reason_prefix, 25.0)
        lookalike_penalty = base_penalty * lookalike_similarity
        applied_penalties.append(f"lookalike:{risk_reason_prefix}")

    raw_score = (
        prob_score * PROB_WEIGHT
        + max(0.0, 100.0 - total_penalty + total_bonus) * RULE_WEIGHT
        + max(0.0, 100.0 - lookalike_penalty * (1 / LOOKALIKE_WEIGHT)) * LOOKALIKE_WEIGHT
    )

    final_score = int(max(0.0, min(100.0, raw_score)))

    if total_penalty >= 50.0 or lookalike_penalty >= 35.0:
        final_score = min(final_score, 30)
    if total_penalty >= 80.0:
        final_score = min(final_score, 10)
    if final_probability >= 0.90:
        final_score = min(final_score, 15)

    level = _score_to_level(final_score)
    label = _level_to_label(level, is_lookalike)

    breakdown = {
        "prob_score": round(prob_score, 2),
        "rule_penalty": round(total_penalty, 2),
        "rule_bonus": round(total_bonus, 2),
        "lookalike_penalty": round(lookalike_penalty, 2),
        "raw_score": round(raw_score, 2),
        "final_score": final_score,
    }

    return SafetyScoreResult(
        url=url,
        safety_score=final_score,
        level=level,
        final_probability=final_probability,
        base_probability=base_probability,
        rule_reasons=reasons,
        is_lookalike=is_lookalike,
        lookalike_brand=lookalike_brand,
        lookalike_similarity=lookalike_similarity,
        lookalike_reason=lookalike_reason_raw,
        score_breakdown=breakdown,
        label=label,
        applied_penalties=applied_penalties,
        applied_bonuses=applied_bonuses,
    )


def run_full_pipeline(
    urls: List[str],
    model_path: Path = Path("models/lgbm_korea/model.joblib"),
    scaler_path: Path = Path("models/lgbm_korea/scaler.joblib"),
    whitelist_csv: Path = Path("data/whitelist.csv"),
    blacklist_csv: Path = Path("data/blacklist.csv"),
    curated_legit_csv: Path = Path("data/legit_curated_urls.csv"),
    reference_csv: Path = Path("data/combined_binary_urls_new.csv"),
    threshold: float = 0.5,
    similarity_threshold: float = 0.80,
) -> pd.DataFrame:
    list_results: List[Dict] = []
    urls_for_model: List[str] = []

    urls_after_policy: List[str] = []
    for url in urls:
        db_match = get_policy_match(url)
        if db_match:
            row = policy_match_to_pipeline_result(url, db_match)
            if row:
                list_results.append(row)
                continue
        urls_after_policy.append(url)

    whitelist = load_domain_list(whitelist_csv)
    blacklist = load_domain_list(blacklist_csv)

    for url in urls_after_policy:
        hit = check_lists(url, whitelist, blacklist, threshold)
        if hit:
            list_results.append(hit)
        else:
            urls_for_model.append(url)

    model_predict_results: List[Dict] = []

    if urls_for_model:
        model = joblib.load(model_path)
        feat_json = model_path.parent / "feature_cols.json"

        if feat_json.exists():
            with open(feat_json) as f:
                feature_columns = json.load(f)
        else:
            feature_columns = list(model.feature_names_in_)

        urls_df, x, detected_numeric = preprocess_urls(urls_for_model, feature_columns)
        numeric_for_scaling = [c for c in detected_numeric if c in x.columns]

        if not scaler_path.exists():
            raise FileNotFoundError(
                f"Scaler artifact not found: {scaler_path}\n"
                "모델 학습 시 scaler를 함께 저장했는지 확인하세요."
            )

        scaler: Optional[StandardScaler] = None
        artifact = joblib.load(scaler_path)

        if isinstance(artifact, dict):
            scaler = artifact.get("scaler")
            numeric_for_scaling = [
                c for c in artifact.get("numeric_features", detected_numeric) if c in x.columns
            ]
        elif isinstance(artifact, StandardScaler):
            scaler = artifact

        if scaler is not None and numeric_for_scaling:
            x = x.astype(float)
            x.loc[:, numeric_for_scaling] = scaler.transform(x[numeric_for_scaling])

        probs = model.predict_proba(x)[:, 1]

        for row, prob in zip(urls_df.itertuples(index=False), probs):
            rule_result = apply_rule_overrides(
                input_url=row.input_url,
                normalized_url=row.url,
                probability=float(prob),
                threshold=threshold,
                curated_legit_csv=curated_legit_csv,
            )
            model_predict_results.append(rule_result)

    all_predict = list_results + model_predict_results

    def _process(pred: Dict) -> Dict:
        # DB 정책 매칭 결과는 Safety Score 재계산 없이 그대로 반환
        if pred.get("model_version") == "policy-db-v1":
            return {
                "url": pred.get("input_url", pred.get("url", "")),
                "safety_score": int(pred.get("safety_score", 0)),
                "level": pred.get("level", ""),
                "label": pred.get("label", ""),
                "final_probability": float(pred.get("final_probability", 0.0)),
                "base_probability": float(pred.get("base_probability", 0.0)),
                "rule_reasons": pred.get("rule_reasons", ""),
                "is_lookalike": False,
                "lookalike_brand": "",
                "lookalike_similarity": 0.0,
                "lookalike_reason": "",
                "applied_penalties": pred.get("applied_penalties", ""),
                "applied_bonuses": pred.get("applied_bonuses", ""),
                "score_breakdown": pred.get("score_breakdown", ""),
                "model_version": "policy-db-v1",
            }

        url = str(pred.get("input_url", pred.get("url", "")))
        lookalike = check_domain_similarity(
            url,
            threshold=similarity_threshold,
            whitelist_csv=whitelist_csv,
        )

        score_result = compute_safety_score(
            url=url,
            final_probability=float(pred.get("final_probability", 0.0)),
            base_probability=float(pred.get("base_probability", 0.0)),
            rule_reasons=str(pred.get("rule_reasons", "")),
            lookalike_result=lookalike,
        )

        result = score_result.to_dict()
        result["model_version"] = pred.get("model_version", "lgbm-korea-final-v1")
        return result

    rows: List[Dict] = [None] * len(all_predict)  # type: ignore[list-item]

    with ThreadPoolExecutor() as executor:
        future_to_idx = {executor.submit(_process, pred): i for i, pred in enumerate(all_predict)}
        for future in as_completed(future_to_idx):
            idx = future_to_idx[future]
            rows[idx] = future.result()

    return pd.DataFrame(rows)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Safety Score 산출 — URL 피싱 위험도 종합 점수")
    parser.add_argument("--url", type=str, nargs="+", help="검사할 URL")
    parser.add_argument("--url-file", type=Path, default=None, help="URL 목록 파일")
    parser.add_argument("--model", type=Path, default=Path("models/lgbm_korea/model.joblib"))
    parser.add_argument("--scaler-path", type=Path, default=Path("models/lgbm_korea/scaler.joblib"))
    parser.add_argument("--whitelist", type=Path, default=Path("data/whitelist.csv"))
    parser.add_argument("--blacklist", type=Path, default=Path("data/blacklist.csv"))
    parser.add_argument("--curated-legit-csv", type=Path, default=Path("data/legit_curated_urls.csv"))
    parser.add_argument("--reference-csv", type=Path, default=Path("data/combined_binary_urls_new.csv"))
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--similarity-threshold", type=float, default=0.80)
    parser.add_argument("--output-csv", type=Path, default=None)
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    urls: List[str] = []

    if args.url:
        urls.extend(args.url)

    if args.url_file and args.url_file.exists():
        urls.extend([
            line.strip()
            for line in args.url_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ])

    if not urls:
        raise ValueError("--url 또는 --url-file 중 하나는 필요합니다.")

    df = run_full_pipeline(
        urls=urls,
        model_path=args.model,
        scaler_path=args.scaler_path,
        whitelist_csv=args.whitelist,
        blacklist_csv=args.blacklist,
        curated_legit_csv=args.curated_legit_csv,
        reference_csv=args.reference_csv,
        threshold=args.threshold,
        similarity_threshold=args.similarity_threshold,
    )

    display_cols = [
        "url",
        "safety_score",
        "level",
        "label",
        "final_probability",
        "is_lookalike",
        "lookalike_brand",
        "rule_reasons",
        "applied_penalties",
        "model_version",
    ]
    display_cols = [c for c in display_cols if c in df.columns]

    pd.set_option("display.max_colwidth", 60)
    pd.set_option("display.width", 200)
    print(df[display_cols].to_string(index=False))

    if args.output_csv:
        args.output_csv.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(args.output_csv, index=False, encoding="utf-8-sig")
        print(f"\n결과 저장: {args.output_csv}")


if __name__ == "__main__":
    main()