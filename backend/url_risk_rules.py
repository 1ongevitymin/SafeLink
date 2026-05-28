#!/usr/bin/env python3
"""Rule-based overrides that lightly correct edge cases around trusted hosts and redirects."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from preprocessing_pipeline_new import (
    BRAND_ROOTS,
    CLOUD_HOST_FEATURES,
    ROOT_TO_BRANDS,
    SUSPICIOUS_WORDS,
    canonicalize_host,
    extract_registrable_domain,
    extract_url_semantic_signals,
    find_brand_matches,
    load_curated_trust_signals,
)


SUSPICIOUS_HOST_KEYWORDS = ("login", "verify", "secure", "account", "update", "password")

# 경로에서 클라우드 docs/릴리즈 페이지임을 나타내는 세그먼트 키워드
CLOUD_DOCS_PATH_KEYWORDS = {
    "release", "notes", "guide", "status", "docs", "help",
    "documentation", "manual", "reference", "changelog", "overview",
}

# 하드코딩된 브랜드 루트 전체 집합 (curated CSV에 의존하지 않음)
_ALL_BRAND_ROOTS: frozenset = frozenset(
    root for roots in BRAND_ROOTS.values() for root in roots
)

# 인증 관련 서브도메인 힌트 (accounts.*, auth.*, login.* 등)
_AUTH_SUBDOMAIN_HINTS = ("accounts", "auth", "login", "signin", "sso", "id", "identity")


# ── 헬퍼 함수 ───────────────────────────────────────────────────────────────


def _get_cloud_subdomain(host: str) -> Optional[str]:
    """
    클라우드 호스팅 suffix를 제거한 서브도메인 파트를 반환.
    매칭되는 suffix가 없으면 None 반환.

    예시:
        portal-notes.github.io  → "portal-notes"
        docs-product.vercel.app → "docs-product"
        vercel.app (suffix 자체) → ""
    """
    clean_host = (host or "").lower()
    for suffix in CLOUD_HOST_FEATURES:
        if clean_host == suffix:
            return ""
        if clean_host.endswith(f".{suffix}"):
            return clean_host[: -(len(suffix) + 1)]
    return None


def _host_looks_like_auth(host: str) -> bool:
    """
    호스트가 인증 서브도메인처럼 보이는지 확인.
    curated CSV에 의존하지 않고 패턴만으로 판별.

    예: accounts.amazon.com, auth.apple.com, login.microsoft.com → True
        www.google.com, evil-login.xyz → False (root가 brand여야 함)
    """
    parts = host.split(".")
    if len(parts) < 3:
        return False
    subdomain = parts[0]
    root = extract_registrable_domain(host)
    # 서브도메인이 인증 힌트에 해당하고, root가 알려진 브랜드 도메인이어야 함
    return subdomain in _AUTH_SUBDOMAIN_HINTS and root in _ALL_BRAND_ROOTS


def _all_redirect_roots_are_brands(semantic: Dict) -> bool:
    """
    redirect 파라미터의 모든 외부 root 도메인이 알려진 브랜드 루트에 속하면 True.
    외부 redirect root가 아예 없으면 False.
    """
    root_domain = str(semantic.get("root_domain", ""))
    redirect_roots = semantic.get("redirect_roots", [])
    external = [r for r in redirect_roots if r and r != root_domain]
    if not external:
        return False
    return all(r in _ALL_BRAND_ROOTS for r in external)


def _all_embedded_roots_are_brands_or_none(semantic: Dict) -> bool:
    """
    쿼리에 embedded된 외부 root가 없거나, 있으면 모두 알려진 브랜드 루트일 때 True.
    """
    root_domain = str(semantic.get("root_domain", ""))
    embedded_roots = semantic.get("embedded_roots", [])
    external = [r for r in embedded_roots if r and r != root_domain]
    if not external:
        return True  # 없으면 문제 없음
    return all(r in _ALL_BRAND_ROOTS for r in external)


# ── 패턴 판별 함수 ──────────────────────────────────────────────────────────


def is_cloud_docs_pattern(
    host: str,
    path: str,
    semantic: Dict,
    suspicious_keyword_count: int,
) -> bool:
    """
    클라우드 호스팅 + docs/release 성격 경로 + 브랜드 사칭 없음 + 외부 리다이렉트 없음
    + 경로에 피싱 의심 키워드 없음 조건을 모두 만족하면 True 반환.
    """
    # 1. 클라우드 호스팅 확인 + 서브도메인 추출
    subdomain_part = _get_cloud_subdomain(host)
    if subdomain_part is None:
        return False

    # 2. 경로 depth 확인 (최소 2단계 이상)
    path_segments = [seg for seg in path.split("/") if seg]
    if len(path_segments) < 2:
        return False

    # 3. 경로에 docs 키워드 포함
    path_lower = path.lower()
    if not any(kw in path_lower for kw in CLOUD_DOCS_PATH_KEYWORDS):
        return False

    # 4. 경로/쿼리에 피싱 의심 키워드 없음 (Fix 3)
    path_query_text = f"{path_lower} {str(semantic.get('query', '')).lower()}"
    if any(word in path_query_text for word in SUSPICIOUS_WORDS):
        return False

    # 5. 서브도메인 파트에 브랜드 사칭 없음
    if subdomain_part and find_brand_matches(subdomain_part):
        return False

    # 6. 외부 리다이렉트 없음
    if semantic.get("has_external_redirect"):
        return False
    if semantic.get("external_embedded_count", 0) > 0:
        return False

    # 7. 호스트에 의심 키워드 클러스터 없음
    if suspicious_keyword_count >= 2:
        return False

    return True


# ── 메인 룰 함수 ─────────────────────────────────────────────────────────────


def apply_rule_overrides(
    input_url: str,
    normalized_url: str,
    probability: float,
    threshold: float,
    curated_legit_csv: Path = Path("data/legit_curated_urls.csv"),
) -> Dict[str, object]:
    parsed = urlparse(normalized_url)
    host = canonicalize_host(parsed.hostname or "")
    root_domain = extract_registrable_domain(host)
    path = parsed.path or ""

    trust_signals = load_curated_trust_signals(str(curated_legit_csv))
    semantic = extract_url_semantic_signals(normalized_url)

    trusted_hosts = trust_signals["trusted_hosts"]
    trusted_roots = trust_signals["trusted_roots"]
    trusted_auth_hosts = trust_signals["auth_hosts"]

    reasons: List[str] = []
    final_probability = float(probability)

    host_text = host or ""
    suspicious_keyword_count = sum(1 for keyword in SUSPICIOUS_HOST_KEYWORDS if keyword in host_text)
    host_has_digit = any(ch.isdigit() for ch in host_text)
    host_brand_mismatch = bool(find_brand_matches(host_text)) and root_domain not in trusted_roots

    has_external_redirect = bool(semantic["has_external_redirect"])
    has_external_embedded_url = bool(semantic["external_embedded_count"])
    same_brand_family_redirect = bool(semantic["has_same_brand_family_redirect"])
    is_known_auth_host = host in trusted_auth_hosts
    looks_like_auth_path = bool(semantic["auth_path"])
    same_root_redirect = bool(semantic["has_same_root_redirect"])

    # [Fix 1] cross-brand trusted redirect 여부 판별 (BRAND_ROOTS 직접 사용)
    #   - curated CSV에 없어도 accounts.amazon.com, accounts.apple.com 등 인식
    #   - 조건: 호스트가 알려진 브랜드의 인증 서브도메인 + redirect 목적지가 모두 브랜드 루트
    #   예: accounts.amazon.com → github.com  ✅
    #       phish-accounts.xyz → github.com   ❌ (root가 브랜드 아님)
    is_brand_auth_host = (
        is_known_auth_host  # curated CSV 매칭
        or _host_looks_like_auth(host)  # 패턴 기반 매칭 (curated에 없는 경우 보완)
    )
    is_trusted_cross_brand_redirect = (
        is_brand_auth_host
        and has_external_redirect
        and root_domain in _ALL_BRAND_ROOTS          # 호스트 자체가 브랜드 도메인
        and _all_redirect_roots_are_brands(semantic)  # redirect 목적지도 브랜드 도메인
        and _all_embedded_roots_are_brands_or_none(semantic)  # embedded도 브랜드거나 없음
        and not host_brand_mismatch                   # 호스트 자체는 브랜드 사칭 아님
    )

    # [Fix 2] trusted OAuth 제공자 redirect 여부 판별
    #   조건: 브랜드 인증 호스트 + OAuth 파라미터 2개 이상 + redirect 목적지 브랜드
    oauth_param_count = int(semantic.get("oauth_param_count", 0))
    is_trusted_oauth_provider_redirect = (
        is_brand_auth_host
        and oauth_param_count >= 2
        and has_external_redirect
        and root_domain in _ALL_BRAND_ROOTS
        and _all_redirect_roots_are_brands(semantic)
        and not host_brand_mismatch
    )

    strong_malicious_signal = (
        has_external_redirect
        or has_external_embedded_url
        or (suspicious_keyword_count >= 2 and (host_has_digit or "-" in host_text))
        or (host_brand_mismatch and looks_like_auth_path)
    )

    # ── 기존 룰 ────────────────────────────────────────────────────────────

    if has_external_redirect:
        if is_known_auth_host and same_brand_family_redirect:
            # 기존: 같은 브랜드 패밀리 내 리다이렉트
            final_probability = min(final_probability, 0.08)
            reasons.append("trusted_auth_same_brand_redirect")

        elif is_trusted_cross_brand_redirect:
            # [Fix 1] 신뢰된 브랜드 인증 호스트 → 신뢰된 다른 브랜드로의 cross-brand 리다이렉트
            # warn 구간(0.20)으로 cap, block 차단
            final_probability = min(final_probability, 0.20)
            reasons.append("trusted_cross_brand_redirect")

        elif is_trusted_oauth_provider_redirect:
            # [Fix 2] 신뢰된 OAuth 제공자의 표준 OAuth 흐름
            # warn 구간(0.25)으로 cap
            final_probability = min(final_probability, 0.25)
            reasons.append("trusted_oauth_provider_redirect")

        else:
            # 기존: 일반 외부 리다이렉트 → 위험
            final_probability = max(final_probability, 0.995)
            reasons.append("external_redirect_target")

    if host in trusted_hosts or root_domain in trusted_roots:
        if is_known_auth_host and looks_like_auth_path and (same_root_redirect or same_brand_family_redirect):
            final_probability = min(final_probability, 0.05 if same_root_redirect else 0.08)
            reasons.append("trusted_auth_same_site_redirect" if same_root_redirect else "trusted_auth_same_brand_redirect")

        elif (
            has_external_embedded_url
            and looks_like_auth_path
            and not same_brand_family_redirect
            and not is_trusted_cross_brand_redirect   # Fix 1: 이 케이스면 발동 차단
            and not is_trusted_oauth_provider_redirect  # Fix 2: OAuth 케이스면 발동 차단
        ):
            final_probability = max(final_probability, 0.97)
            reasons.append("trusted_host_embedded_external")

        elif is_known_auth_host and looks_like_auth_path and not has_external_redirect:
            final_probability = min(final_probability, 0.12)
            reasons.append("trusted_auth_host")

        elif not strong_malicious_signal and probability < 0.35:
            final_probability = min(final_probability, 0.20)
            reasons.append("trusted_host_soft_cap")

    if host not in trusted_hosts and suspicious_keyword_count >= 2 and ("-" in host_text or host_has_digit):
        final_probability = max(final_probability, 0.98)
        reasons.append("suspicious_host_keyword_cluster")

    if host_brand_mismatch and looks_like_auth_path:
        final_probability = max(final_probability, 0.96)
        reasons.append("brand_domain_mismatch")

    # ── 신규 룰: 클라우드 docs/release 페이지 오탐 보정 ─────────────────────
    if is_cloud_docs_pattern(host, path, semantic, suspicious_keyword_count):
        if not strong_malicious_signal:
            cap = 0.12
            if final_probability > cap:
                final_probability = min(final_probability, cap)
                reasons.append("cloud_docs_pattern_cap")

    # ────────────────────────────────────────────────────────────────────────

    final_prediction = int(final_probability >= threshold)
    deduped_reasons = list(dict.fromkeys(reasons))
    return {
        "input_url": input_url,
        "url": normalized_url,
        "base_probability": float(probability),
        "base_prediction": int(probability >= threshold),
        "final_probability": float(final_probability),
        "final_prediction": int(final_prediction),
        "rule_reasons": ",".join(deduped_reasons),
        "model_version": "lgbm-korea-final-v1",  # ← 추가
    }
