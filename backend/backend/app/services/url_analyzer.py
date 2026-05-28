from pathlib import Path
import time

from safety_score import run_full_pipeline
from app.services.whois_service import get_whois_info
from app.services.dns_service import get_dns_info
from app.services.safe_browsing_service import check_safe_browsing
from app.services.ssl_service import get_ssl_info

BASE_DIR = Path(__file__).resolve().parents[3]

MODEL_PATH = BASE_DIR / "models" / "lgbm_korea" / "model.joblib"
SCALER_PATH = BASE_DIR / "models" / "lgbm_korea" / "scaler.joblib"
CURATED_LEGIT_PATH = BASE_DIR / "data" / "legit_curated_urls.csv"
REFERENCE_PATH = BASE_DIR / "data" / "combined_binary_urls_new.csv"


def map_pipeline_result_to_backend(row: dict) -> dict:
    label_map = {
        "legitimate": "safe",
        "caution": "suspicious",
        "phishing": "phishing",
    }

    pipeline_label = str(row.get("label", "caution")).lower()
    prediction_label = label_map.get(pipeline_label, "suspicious")

    safety_score = int(float(row.get("safety_score", 50)))
    risk_score = round(1 - (safety_score / 100), 2)

    level = row.get("level", "CAUTION")
    rule_reasons = row.get("rule_reasons", "") or ""
    final_probability = float(row.get("final_probability", 0.0))
    base_probability = float(row.get("base_probability", 0.0))
    is_lookalike = bool(row.get("is_lookalike", False))
    lookalike_brand = row.get("lookalike_brand", "") or ""

    reason_parts = [
        f"Safety Score: {safety_score}",
        f"Level: {level}",
        f"Final Probability: {final_probability:.4f}",
        f"Base Probability: {base_probability:.4f}",
    ]

    if rule_reasons:
        reason_parts.append(f"Rules: {rule_reasons}")
    if is_lookalike:
        reason_parts.append(f"Lookalike: {lookalike_brand or 'detected'}")

    url_score = round((1 - safety_score / 100) * 60)

    return {
        "prediction_label": prediction_label,
        "risk_score": risk_score,
        "reason": " | ".join(reason_parts),
        "model_version": row.get("model_version", "lgbm-korea-final-v1"),
        "safety_score": safety_score,
        "url_score": url_score,
        "level": level,
        "final_probability": final_probability,
        "base_probability": base_probability,
        "rule_reasons": rule_reasons if rule_reasons else None,
    }


def merge_safe_browsing(final_result: dict, safe_browsing_result: dict) -> dict:
    merged = dict(final_result)

    safe_browsing_hit = safe_browsing_result.get("safe_browsing_hit", False)
    safe_browsing_threats = safe_browsing_result.get("safe_browsing_threats", [])
    safe_browsing_available = safe_browsing_result.get("safe_browsing_available", False)

    if safe_browsing_hit:
        merged["prediction_label"] = "phishing"
        merged["risk_score"] = max(float(merged.get("risk_score", 0)), 0.95)
        merged["level"] = "DANGER"

        existing_reason = merged.get("reason") or ""
        sb_reason = f"Google Safe Browsing matched: {', '.join(safe_browsing_threats)}"
        merged["reason"] = f"{existing_reason} | {sb_reason}" if existing_reason else sb_reason

    merged["safe_browsing_hit"] = safe_browsing_hit
    merged["safe_browsing_threats"] = (
        ",".join(safe_browsing_threats) if safe_browsing_threats else None
    )
    merged["safe_browsing_available"] = safe_browsing_available

    return merged


def apply_dns_rule(final_result: dict, dns_result: dict) -> dict:
    merged = dict(final_result)

    reason_parts = []

    if dns_result.get("dns_available") is False:
        reason_parts.append("DNS unavailable")

    if dns_result.get("has_mx") is False:
        reason_parts.append("No MX record")

    if dns_result.get("ns_count", 0) == 0:
        reason_parts.append("No NS record")

    if dns_result.get("ip_count", 0) == 0:
        reason_parts.append("No A record")
    
    if dns_result.get("is_private_ip") is True:
        reason_parts.append("Private IP detected")

    if reason_parts:
        current_risk = float(merged.get("risk_score", 0))
        merged["risk_score"] = min(round(current_risk + 0.05, 2), 1.0)

        existing_reason = merged.get("reason") or ""
        dns_reason = "DNS Features: " + ", ".join(reason_parts)
        merged["reason"] = f"{existing_reason} | {dns_reason}" if existing_reason else dns_reason

        if merged["risk_score"] >= 0.7 and merged.get("prediction_label") == "safe":
            merged["prediction_label"] = "suspicious"

    return merged

def apply_ssl_rule(final_result: dict, ssl_result: dict) -> dict:
    merged = dict(final_result)

    reason_parts = []

    if ssl_result.get("ssl_available") is False:
        reason_parts.append("SSL unavailable")

    if ssl_result.get("ssl_is_expired") is True:
        reason_parts.append("SSL expired")

    days_until_expiry = ssl_result.get("ssl_days_until_expiry")
    if days_until_expiry is not None and days_until_expiry <= 7:
        reason_parts.append("SSL expires soon")

    valid_days = ssl_result.get("ssl_valid_days")
    if valid_days is not None and valid_days <= 30:
        reason_parts.append("Very short SSL validity")

    if ssl_result.get("ssl_is_lets_encrypt") is True:
        reason_parts.append("Let's Encrypt certificate")

    if reason_parts:
        current_risk = float(merged.get("risk_score", 0))
        merged["risk_score"] = min(round(current_risk + 0.05, 2), 1.0)

        existing_reason = merged.get("reason") or ""
        ssl_reason = "SSL Features: " + ", ".join(reason_parts)
        merged["reason"] = f"{existing_reason} | {ssl_reason}" if existing_reason else ssl_reason

        if merged["risk_score"] >= 0.7 and merged.get("prediction_label") == "safe":
            merged["prediction_label"] = "suspicious"

    return merged

def set_default_whois_result(final_result: dict) -> None:
    final_result["whois_duration_ms"] = 0
    final_result["whois_available"] = False
    final_result["whois_cache_hit"] = False
    final_result["domain_age_days"] = None
    final_result["is_new_domain"] = None


def set_default_dns_result(final_result: dict) -> None:
    final_result["dns_duration_ms"] = 0
    final_result["dns_available"] = False
    final_result["dns_cache_hit"] = False
    final_result["has_mx"] = None
    final_result["mx_count"] = None
    final_result["ns_count"] = None
    final_result["a_count"] = None
    final_result["ip_count"] = None
    final_result["resolved_ip"] = None
    final_result["is_private_ip"] = None

def set_default_ssl_result(final_result: dict) -> None:
    final_result["ssl_duration_ms"] = 0
    final_result["ssl_available"] = False
    final_result["ssl_cache_hit"] = False
    final_result["ssl_issuer"] = None
    final_result["ssl_subject"] = None
    final_result["ssl_valid_days"] = None
    final_result["ssl_days_until_expiry"] = None
    final_result["ssl_is_expired"] = None
    final_result["ssl_is_lets_encrypt"] = None

def set_default_safe_browsing_result(final_result: dict) -> None:
    final_result["safe_browsing_hit"] = False
    final_result["safe_browsing_threats"] = None
    final_result["safe_browsing_available"] = False
    final_result["safe_browsing_duration_ms"] = 0


def analyze_url(url: str, db) -> dict:
    total_start = time.perf_counter()

    pipeline_start = time.perf_counter()
    df = run_full_pipeline(
        urls=[url],
        model_path=MODEL_PATH,
        scaler_path=SCALER_PATH,
        curated_legit_csv=CURATED_LEGIT_PATH,
        reference_csv=REFERENCE_PATH,
    )
    pipeline_elapsed_ms = int((time.perf_counter() - pipeline_start) * 1000)

    if df.empty:
        raise ValueError("Pipeline returned no result.")

    row = df.iloc[0].to_dict()
    final_result = map_pipeline_result_to_backend(row)

    if final_result.get("model_version") == "policy-db-v1":
        total_elapsed_ms = int((time.perf_counter() - total_start) * 1000)

        final_result["analysis_duration_ms"] = total_elapsed_ms
        final_result["pipeline_duration_ms"] = pipeline_elapsed_ms

        set_default_whois_result(final_result)
        set_default_dns_result(final_result)
        set_default_ssl_result(final_result)
        set_default_safe_browsing_result(final_result)

        return final_result

    whois_start = time.perf_counter()
    whois_result = get_whois_info(db, url)
    whois_elapsed_ms = int((time.perf_counter() - whois_start) * 1000)

    dns_start = time.perf_counter()
    dns_result = get_dns_info(db, url)
    dns_elapsed_ms = int((time.perf_counter() - dns_start) * 1000)

    final_result = apply_dns_rule(final_result, dns_result)

    ssl_start = time.perf_counter()
    ssl_result = get_ssl_info(db, url)
    ssl_elapsed_ms = int((time.perf_counter() - ssl_start) * 1000)

    final_result = apply_ssl_rule(final_result, ssl_result)

    sb_start = time.perf_counter()
    safe_browsing_result = check_safe_browsing(url)
    sb_elapsed_ms = int((time.perf_counter() - sb_start) * 1000)

    final_result = merge_safe_browsing(final_result, safe_browsing_result)

    total_elapsed_ms = int((time.perf_counter() - total_start) * 1000)

    final_result["analysis_duration_ms"] = total_elapsed_ms
    final_result["pipeline_duration_ms"] = pipeline_elapsed_ms

    final_result["whois_duration_ms"] = whois_elapsed_ms
    final_result["whois_available"] = whois_result.get("whois_available", False)
    final_result["whois_cache_hit"] = whois_result.get("cache_hit", False)
    final_result["domain_age_days"] = whois_result.get("domain_age_days")
    final_result["is_new_domain"] = whois_result.get("is_new_domain")

    final_result["dns_duration_ms"] = dns_elapsed_ms
    final_result["dns_available"] = dns_result.get("dns_available", False)
    final_result["dns_cache_hit"] = dns_result.get("cache_hit", False)
    final_result["has_mx"] = dns_result.get("has_mx")
    final_result["mx_count"] = dns_result.get("mx_count")
    final_result["ns_count"] = dns_result.get("ns_count")
    final_result["a_count"] = dns_result.get("a_count")
    final_result["ip_count"] = dns_result.get("ip_count")
    final_result["resolved_ip"] = dns_result.get("resolved_ip")
    final_result["is_private_ip"] = dns_result.get("is_private_ip")

    final_result["ssl_duration_ms"] = ssl_elapsed_ms
    final_result["ssl_available"] = ssl_result.get("ssl_available", False)
    final_result["ssl_cache_hit"] = ssl_result.get("cache_hit", False)
    final_result["ssl_issuer"] = ssl_result.get("ssl_issuer")
    final_result["ssl_subject"] = ssl_result.get("ssl_subject")
    final_result["ssl_valid_days"] = ssl_result.get("ssl_valid_days")
    final_result["ssl_days_until_expiry"] = ssl_result.get("ssl_days_until_expiry")
    final_result["ssl_is_expired"] = ssl_result.get("ssl_is_expired")
    final_result["ssl_is_lets_encrypt"] = ssl_result.get("ssl_is_lets_encrypt")
    
    final_result["safe_browsing_duration_ms"] = sb_elapsed_ms

    return final_result