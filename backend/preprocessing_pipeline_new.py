#!/usr/bin/env python3
"""Preprocessing pipeline for the generalized URL-only phishing model."""

from __future__ import annotations

import argparse
import html
import hashlib
import ipaddress
import logging
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, unquote, urlparse, urlunparse

import pandas as pd
import tldextract
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.preprocessing import StandardScaler


LOGGER = logging.getLogger("preprocessing_pipeline_new")
TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=None)

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "password",
    "bank",
    "signin",
    "confirm",
    "webscr",
]
AUTH_HINTS = {"login", "signin", "sign-in", "auth", "oauth", "session", "account", "identifier"}
REDIRECT_PARAM_NAMES = {
    "continue",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "redirect_to",
    "return",
    "return_to",
    "return_url",
    "returnurl",
    "next",
    "next_url",
    "target",
    "dest",
    "dest_url",
    "destination",
    "url",
    "callback",
    "followup",
}
OAUTH_PARAM_NAMES = {
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
}
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "rb.gy",
    "soo.gd",
    "cutt.ly",
    "shorturl.at",
}
SUSPICIOUS_TLDS = {"top", "cfd", "site", "sbs", "xyz", "click", "icu", "fit", "rest"}
CLOUD_HOST_FEATURES = {
    "firebaseapp.com": "cloud_provider_firebase",
    "web.app": "cloud_provider_firebase",
    "vercel.app": "cloud_provider_vercel",
    "netlify.app": "cloud_provider_netlify",
    "github.io": "cloud_provider_github_pages",
    "pages.dev": "cloud_provider_cloudflare_pages",
    "workers.dev": "cloud_provider_cloudflare_workers",
    "wixsite.com": "cloud_provider_wix",
    "weebly.com": "cloud_provider_weebly",
    "blogspot.com": "cloud_provider_blogspot",
    "azurewebsites.net": "cloud_provider_azure",
}
TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
DIGIT_NORMALIZATION = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
    }
)
BRAND_ALIASES = {
    "google": {"google", "gmail"},
    "github": {"github"},
    "microsoft": {"microsoft", "office", "outlook", "live", "azure"},
    "amazon": {"amazon", "aws"},
    "apple": {"apple", "appleid", "icloud"},
    "paypal": {"paypal"},
    "naver": {"naver"},
    "kakao": {"kakao"},
    "openai": {"openai", "chatgpt"},
    "facebook": {"facebook", "instagram", "meta"},
    "linkedin": {"linkedin"},
    "dropbox": {"dropbox"},
    "atlassian": {"atlassian", "jira", "confluence"},
    "bankofamerica": {"bankofamerica", "bofa"},
    "netflix": {"netflix"},
    # 한국 금융/핀테크 브랜드
    "kakaobank": {"kakaobank"},
    "kbstar": {"kbstar", "kbbank", "kookmin"},
    "shinhan": {"shinhan"},
    "toss": {"toss"},
    "woori": {"woori"},
    "hana": {"hana", "hanabank"},
    # 글로벌 주요 브랜드
    "twitter": {"twitter", "x"},
    "tiktok": {"tiktok"},
    "adobe": {"adobe"},
    "zoom": {"zoom"},
    "salesforce": {"salesforce"},
    "stripe": {"stripe"},
}
BRAND_ROOTS = {
    "google": {"google.com"},
    "github": {"github.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "live.com"},
    "amazon": {"amazon.com", "amazonaws.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com"},
    "naver": {"naver.com"},
    "kakao": {"kakao.com"},
    "openai": {"openai.com"},
    "facebook": {"facebook.com", "instagram.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "atlassian": {"atlassian.com"},
    "bankofamerica": {"bankofamerica.com"},
    "netflix": {"netflix.com"},
    # 한국 금융/핀테크 브랜드
    "kakaobank": {"kakaobank.com"},
    "kbstar": {"kbstar.com"},
    "shinhan": {"shinhan.com", "shinhancard.com"},
    "toss": {"toss.im"},
    "woori": {"wooribank.com"},
    "hana": {"hanabank.com", "kebhana.com"},
    # 글로벌 주요 브랜드
    "twitter": {"twitter.com", "x.com"},
    "tiktok": {"tiktok.com"},
    "adobe": {"adobe.com"},
    "zoom": {"zoom.us"},
    "salesforce": {"salesforce.com"},
    "stripe": {"stripe.com"},
}
ROOT_TO_BRANDS = {
    root: {brand for brand, roots in BRAND_ROOTS.items() if root in roots}
    for root_set in BRAND_ROOTS.values()
    for root in root_set
}


def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)s | %(message)s",
    )


def infer_url_column(df: pd.DataFrame, explicit_column: Optional[str] = None) -> str:
    if explicit_column and explicit_column in df.columns:
        return explicit_column
    for col in ["url", "URL", "link", "raw_url"]:
        if col in df.columns:
            return col
    raise ValueError("Unable to find URL column.")


def infer_target_column(df: pd.DataFrame, explicit_column: Optional[str] = None) -> Optional[str]:
    if explicit_column:
        return explicit_column if explicit_column in df.columns else None
    for col in ["target", "label", "class", "is_phishing", "y"]:
        if col in df.columns:
            return col
    return None


def clean_url_value(value: object) -> Optional[str]:
    if pd.isna(value):
        return None
    url = html.unescape(str(value)).strip()
    if not url:
        return None
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def canonicalize_url_for_dedup(url: str) -> str:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "http").lower()
    host = canonicalize_host(parsed.hostname or "")
    netloc = host
    if parsed.port:
        default_port = 443 if scheme == "https" else 80
        if parsed.port != default_port:
            netloc = f"{host}:{parsed.port}"

    path = decode_url_value(parsed.path or "/")
    path = re.sub(r"/+", "/", path)
    path = path if path.startswith("/") else f"/{path}"
    if path != "/":
        path = path.rstrip("/")

    params = parse_qs(parsed.query or "", keep_blank_values=True)
    allowed_params = []
    for key, values in params.items():
        key_l = key.lower()
        if key_l.startswith("utm_") or key_l in {"gclid", "fbclid", "mc_cid", "mc_eid"}:
            continue
        for value in values:
            allowed_params.append((key_l, decode_url_value(value)))
    query = "&".join(f"{k}={v}" for k, v in sorted(allowed_params))
    return urlunparse((scheme, netloc, path, "", query, ""))


def extract_template_signature(url: str) -> str:
    parsed = urlparse(url)
    host = canonicalize_host(parsed.hostname or "")
    root = extract_registrable_domain(host)
    path = decode_url_value(parsed.path or "/").lower()
    path = re.sub(r"/+", "/", path)
    path_parts = [part for part in path.split("/") if part]
    normalized_parts = []
    for part in path_parts[:4]:
        token = re.sub(r"\d+", "{num}", part)
        token = re.sub(r"[a-f0-9]{8,}", "{hex}", token)
        if len(token) > 16:
            token = "{long}"
        normalized_parts.append(token)

    params = parse_qs(parsed.query or "", keep_blank_values=True)
    q_keys = sorted(key.lower() for key in params.keys())
    q_key_sig = ",".join(q_keys[:6])
    return f"{root}|{'/'.join(normalized_parts)}|q:{q_key_sig}|frag:{int(bool(parsed.fragment))}"


def extract_pattern_hash(url: str) -> str:
    sig = extract_template_signature(url)
    return hashlib.sha1(sig.encode("utf-8")).hexdigest()[:16]


def canonicalize_host(host: str) -> str:
    host = (host or "").lower().strip()
    if host.startswith("www."):
        return host[4:]
    return host


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    ent = 0.0
    for count in freq.values():
        p = count / n
        ent -= p * math.log2(p)
    return ent


def is_ip(host: str) -> int:
    if not host:
        return 0
    try:
        ipaddress.ip_address(host)
        return 1
    except ValueError:
        return 0


def extract_registrable_domain(host: str) -> str:
    clean_host = (host or "").lower().strip()
    if not clean_host:
        return ""
    if is_ip(clean_host):
        return clean_host
    extracted = TLD_EXTRACTOR(clean_host)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return clean_host


def tokenize_text(text: str) -> List[str]:
    return [token for token in TOKEN_SPLIT_RE.split((text or "").lower()) if token]


def normalize_brand_token(token: str) -> str:
    return token.lower().translate(DIGIT_NORMALIZATION)


def find_brand_matches(*texts: str) -> set[str]:
    matches: set[str] = set()
    for text in texts:
        for token in tokenize_text(text):
            normalized = normalize_brand_token(token)
            for brand, aliases in BRAND_ALIASES.items():
                if normalized in aliases:
                    matches.add(brand)
    return matches


def is_shortener_host(host: str) -> bool:
    clean_host = canonicalize_host(host)
    return clean_host in SHORTENERS or any(clean_host.endswith(f".{item}") for item in SHORTENERS)


def detect_cloud_provider_feature(host: str) -> str:
    clean_host = (host or "").lower()
    for suffix, feature_name in CLOUD_HOST_FEATURES.items():
        if clean_host == suffix or clean_host.endswith(f".{suffix}"):
            return feature_name
    return ""


def decode_url_value(value: str, max_rounds: int = 2) -> str:
    decoded = value or ""
    for _ in range(max_rounds):
        newer = unquote(decoded)
        if newer == decoded:
            break
        decoded = newer
    return decoded


def is_auth_like(host: str, path: str) -> bool:
    host_text = (host or "").lower()
    path_text = (path or "").lower()
    return any(hint in host_text for hint in AUTH_HINTS) or any(hint in path_text for hint in AUTH_HINTS)


@lru_cache(maxsize=1)
def load_curated_trust_signals(curated_legit_csv: str = "data/legit_curated_urls.csv") -> Dict[str, frozenset[str]]:
    path = Path(curated_legit_csv)
    if not path.exists():
        return {
            "trusted_hosts": frozenset(),
            "trusted_roots": frozenset(),
            "auth_hosts": frozenset(),
        }

    df = pd.read_csv(path)
    if "url" not in df.columns:
        return {
            "trusted_hosts": frozenset(),
            "trusted_roots": frozenset(),
            "auth_hosts": frozenset(),
        }

    trusted_hosts = set()
    trusted_roots = set()
    auth_hosts = set()
    for url in df["url"].dropna().astype(str):
        parsed = urlparse(url)
        host = canonicalize_host(parsed.hostname or "")
        root = extract_registrable_domain(host)
        if host:
            trusted_hosts.add(host)
        if root:
            trusted_roots.add(root)
        if host and is_auth_like(host, parsed.path or ""):
            auth_hosts.add(host)
    return {
        "trusted_hosts": frozenset(trusted_hosts),
        "trusted_roots": frozenset(trusted_roots),
        "auth_hosts": frozenset(auth_hosts),
    }


def _iter_query_link_hosts(params: Dict[str, List[str]]) -> Iterable[Tuple[str, str, str]]:
    for key, values in params.items():
        for value in values:
            decoded = decode_url_value(value)
            parsed = urlparse(decoded)
            host = canonicalize_host(parsed.hostname or "")
            if host:
                yield key.lower(), host, extract_registrable_domain(host)


def extract_url_semantic_signals(url: str) -> Dict[str, object]:
    parsed = urlparse(url)
    host = canonicalize_host(parsed.hostname or "")
    path = parsed.path or ""
    query = parsed.query or ""
    path_depth = len([seg for seg in path.split("/") if seg])
    root_domain = extract_registrable_domain(host)
    params = parse_qs(query, keep_blank_values=True)
    links = list(_iter_query_link_hosts(params))
    embedded_hosts = [host_name for _, host_name, _ in links]
    embedded_roots = [root for _, _, root in links if root]
    redirect_roots = [root for key, _, root in links if key in REDIRECT_PARAM_NAMES and root]

    matched_brands_host = find_brand_matches(host)
    matched_brands_path = find_brand_matches(path)
    matched_brands_query = find_brand_matches(query)
    matched_brands_full = matched_brands_host | matched_brands_path | matched_brands_query
    expected_brand_roots = {root for brand in matched_brands_full for root in BRAND_ROOTS.get(brand, set())}
    host_brand_families = set(ROOT_TO_BRANDS.get(root_domain, set())) | matched_brands_host
    redirect_brand_families = {
        brand
        for root in redirect_roots
        for brand in ROOT_TO_BRANDS.get(root, set())
    }

    trust_signals = load_curated_trust_signals()
    cloud_feature = detect_cloud_provider_feature(host)
    shortener_slug = path.strip("/")
    matched_brands = matched_brands_full
    path_or_query_has_keywords = any(word in f"{path.lower()} {query.lower()}" for word in SUSPICIOUS_WORDS)
    host_labels = [part for part in host.split(".") if part]
    tld = host_labels[-1] if host_labels else ""
    host_has_hyphen = "-" in host
    shortener_with_benign_tracking = int(
        is_shortener_host(host)
        and any(key.lower().startswith("utm_") for key in params)
        and not bool(find_brand_matches(shortener_slug))
    )
    same_brand_or_trusted_redirect = int(
        bool(redirect_roots)
        and (
            bool(host_brand_families & redirect_brand_families)
            or any(root in trust_signals["trusted_roots"] for root in redirect_roots)
        )
    )
    trusted_subdomain_deep_path = int(root_domain in trust_signals["trusted_roots"] and path_depth >= 3)
    trusted_auth_pattern = int(host in trust_signals["auth_hosts"] and is_auth_like(host, path))
    cloud_host_without_brand_abuse = int(bool(cloud_feature) and not bool(matched_brands) and not bool(redirect_roots))
    root_only_phish_like = int(path in {"", "/"} and not query and (host_has_hyphen or root_domain not in trust_signals["trusted_roots"]))
    low_signal_phish_pattern = int(path_depth <= 1 and len(query) <= 6 and not path_or_query_has_keywords and root_domain not in trust_signals["trusted_roots"])
    no_keyword_but_suspicious_root = int(not path_or_query_has_keywords and host_has_hyphen and root_domain not in trust_signals["trusted_roots"])
    suspicious_tld_root_only = int(path in {"", "/"} and not query and tld in SUSPICIOUS_TLDS)
    brandlike_hyphen_root = int(host_has_hyphen and bool(matched_brands) and path in {"", "/"})

    return {
        "host": host,
        "path": path,
        "query": query,
        "root_domain": root_domain,
        "params": params,
        "redirect_param_count": sum(1 for key in params if key.lower() in REDIRECT_PARAM_NAMES),
        "embedded_hosts": embedded_hosts,
        "embedded_roots": embedded_roots,
        "redirect_roots": redirect_roots,
        "has_redirect_param": int(any(key.lower() in REDIRECT_PARAM_NAMES for key in params)),
        "has_embedded_url": int(bool(embedded_hosts)),
        "has_external_redirect": int(any(root and root != root_domain for root in redirect_roots)),
        "has_same_root_redirect": int(any(root and root == root_domain for root in redirect_roots)),
        "has_same_brand_family_redirect": int(bool(host_brand_families & redirect_brand_families)),
        "external_embedded_count": sum(1 for root in embedded_roots if root and root != root_domain),
        "oauth_param_count": sum(1 for key in params if key.lower() in OAUTH_PARAM_NAMES),
        "matched_brands_full": matched_brands_full,
        "matched_brands_host": matched_brands_host,
        "matched_brands_path": matched_brands_path,
        "matched_brands_query": matched_brands_query,
        "brand_domain_mismatch": int(bool(expected_brand_roots) and root_domain not in expected_brand_roots),
        "shortener_host": int(is_shortener_host(host)),
        "shortener_slug": shortener_slug,
        "shortener_slug_has_brand": int(bool(find_brand_matches(shortener_slug))),
        "shortener_slug_has_keyword": int(any(word in shortener_slug.lower() for word in SUSPICIOUS_WORDS)),
        "known_auth_host": int(host in trust_signals["auth_hosts"]),
        "auth_host": int(is_auth_like(host, "")),
        "auth_path": int(is_auth_like("", path)),
        "trusted_root": int(root_domain in trust_signals["trusted_roots"]),
        "cloud_feature": cloud_feature,
        "is_cloud_hosted": int(bool(cloud_feature)),
        "cloud_brand_mismatch": int(bool(cloud_feature) and bool(expected_brand_roots) and root_domain not in expected_brand_roots),
        "same_brand_or_trusted_redirect": same_brand_or_trusted_redirect,
        "trusted_subdomain_deep_path": trusted_subdomain_deep_path,
        "trusted_auth_pattern": trusted_auth_pattern,
        "shortener_with_benign_tracking": shortener_with_benign_tracking,
        "cloud_host_without_brand_abuse": cloud_host_without_brand_abuse,
        "root_only_phish_like": root_only_phish_like,
        "low_signal_phish_pattern": low_signal_phish_pattern,
        "no_keyword_but_suspicious_root": no_keyword_but_suspicious_root,
        "suspicious_tld_root_only": suspicious_tld_root_only,
        "brandlike_hyphen_root": brandlike_hyphen_root,
    }


def extract_group_key(url: str) -> str:
    parsed = urlparse(url)
    host = canonicalize_host(parsed.hostname or "")
    root = extract_registrable_domain(host)
    return root or host or "__missing__"


def extract_features(url: str) -> Dict[str, float]:
    parsed = urlparse(url)
    full = url.lower()
    semantic = extract_url_semantic_signals(url)
    host = str(semantic["host"])
    path = str(semantic["path"])
    query = str(semantic["query"])

    digit_count = sum(ch.isdigit() for ch in url)
    alpha_count = sum(ch.isalpha() for ch in url)
    special_count = sum(not ch.isalnum() for ch in url)
    url_len = len(url)

    parts = [token for token in host.split(".") if token]
    host_is_ip = is_ip(host)
    subdomain_count = max(len(parts) - 2, 0) if not host_is_ip else 0
    tld_length = len(parts[-1]) if len(parts) >= 2 and not host_is_ip else 0
    path_depth_raw = len([seg for seg in path.split("/") if seg])
    num_params_raw = len([q for q in query.split("&") if q]) if query else 0
    path_depth = min(path_depth_raw, 6)
    num_params = min(num_params_raw, 8)
    brand_match_count = len(semantic["matched_brands_full"])
    suspicious_path_hits = sum(1 for word in SUSPICIOUS_WORDS if word in f"{host.lower()} {path.lower()}")
    cloud_feature = str(semantic["cloud_feature"])

    slash_count_raw = url.count("/")
    equal_count_raw = url.count("=")
    path_length_raw = len(path)
    query_length_raw = len(query)

    features: Dict[str, float] = {
        "url_length": url_len,
        "hostname_length": len(host),
        "path_length": min(path_length_raw, 120),
        "query_length": min(query_length_raw, 180),
        "path_depth": path_depth,
        "num_params": num_params,
        "dot_count": url.count("."),
        "dash_count": url.count("-"),
        "underscore_count": url.count("_"),
        "slash_count": min(slash_count_raw, 10),
        "question_count": url.count("?"),
        "equal_count": min(equal_count_raw, 6),
        "amp_count": url.count("&"),
        "at_count": url.count("@"),
        "digit_count": digit_count,
        "alpha_count": alpha_count,
        "special_count": special_count,
        "digit_ratio": digit_count / max(url_len, 1),
        "special_ratio": special_count / max(url_len, 1),
        "uppercase_ratio": sum(ch.isupper() for ch in url) / max(url_len, 1),
        "subdomain_count": subdomain_count,
        "tld_length": tld_length,
        "unique_char_count": len(set(url)),
        "url_entropy": shannon_entropy(url),
        "redirect_param_count": int(semantic["redirect_param_count"]),
        "embedded_url_count": len(semantic["embedded_hosts"]),
        "external_embedded_count": int(semantic["external_embedded_count"]),
        "brand_match_count": brand_match_count,
        "oauth_param_count": int(semantic["oauth_param_count"]),
        "suspicious_path_keyword_hits": suspicious_path_hits,
        "shortener_slug_length": len(str(semantic["shortener_slug"])),
        "path_length_sat": min(path_length_raw, 80),
        "query_length_sat": min(query_length_raw, 120),
        "path_depth_sat": min(path_depth_raw, 4),
        "num_params_sat": min(num_params_raw, 4),
        "slash_count_sat": min(slash_count_raw, 6),
        "equal_count_sat": min(equal_count_raw, 4),
        "has_ip": host_is_ip,
        "has_punycode": int("xn--" in host),
        "has_https": int((parsed.scheme or "").lower() == "https"),
        "https_in_domain": int("https" in host),
        "is_shortener": int(semantic["shortener_host"]),
        "has_redirect_param": int(semantic["has_redirect_param"]),
        "has_embedded_url": int(semantic["has_embedded_url"]),
        "has_external_redirect": int(semantic["has_external_redirect"]),
        "has_same_root_redirect": int(semantic["has_same_root_redirect"]),
        "has_same_brand_family_redirect": int(semantic["has_same_brand_family_redirect"]),
        "has_auth_host": int(semantic["auth_host"]),
        "has_auth_path": int(semantic["auth_path"]),
        "is_known_auth_host": int(semantic["known_auth_host"]),
        "brand_in_host": int(bool(semantic["matched_brands_host"])),
        "brand_in_path": int(bool(semantic["matched_brands_path"])),
        "brand_in_query": int(bool(semantic["matched_brands_query"])),
        "brand_domain_mismatch": int(semantic["brand_domain_mismatch"]),
        "is_cloud_hosted": int(semantic["is_cloud_hosted"]),
        "cloud_brand_mismatch": int(semantic["cloud_brand_mismatch"]),
        "shortener_slug_has_brand": int(semantic["shortener_slug_has_brand"]),
        "shortener_slug_has_keyword": int(semantic["shortener_slug_has_keyword"]),
        "has_trusted_root": int(semantic["trusted_root"]),
        "same_brand_or_trusted_redirect": int(semantic["same_brand_or_trusted_redirect"]),
        "trusted_subdomain_deep_path": int(semantic["trusted_subdomain_deep_path"]),
        "trusted_auth_pattern": int(semantic["trusted_auth_pattern"]),
        "shortener_with_benign_tracking": int(semantic["shortener_with_benign_tracking"]),
        "cloud_host_without_brand_abuse": int(semantic["cloud_host_without_brand_abuse"]),
        "root_only_phish_like": int(semantic["root_only_phish_like"]),
        "low_signal_phish_pattern": int(semantic["low_signal_phish_pattern"]),
        "no_keyword_but_suspicious_root": int(semantic["no_keyword_but_suspicious_root"]),
        "suspicious_tld_root_only": int(semantic["suspicious_tld_root_only"]),
        "brandlike_hyphen_root": int(semantic["brandlike_hyphen_root"]),
    }

    for feature_name in CLOUD_HOST_FEATURES.values():
        features[feature_name] = int(cloud_feature == feature_name)

    host_path_text = f"{host.lower()} {path.lower()}"
    for word in SUSPICIOUS_WORDS:
        features[f"kw_{word}"] = int(word in host_path_text)
    features["kw_total_hits"] = sum(features[f"kw_{word}"] for word in SUSPICIOUS_WORDS)
    return features


def clean_dataset(df: pd.DataFrame, url_col: str, target_col: str) -> pd.DataFrame:
    original_rows = len(df)
    working = df.copy()
    working[url_col] = working[url_col].map(clean_url_value)
    working = working.dropna(subset=[url_col]).copy()
    working[target_col] = pd.to_numeric(working[target_col], errors="coerce")
    working = working[working[target_col].isin([0, 1])].copy()
    working[target_col] = working[target_col].astype("int8")
    before_dedup = len(working)
    working["canonical_url"] = working[url_col].map(canonicalize_url_for_dedup)
    working["template_signature"] = working[url_col].map(extract_template_signature)
    working["pattern_hash"] = working[url_col].map(extract_pattern_hash)
    working["domain_group"] = working[url_col].map(extract_group_key)
    working = working.drop_duplicates(subset=["canonical_url"], keep="first").copy()

    # Stage-2 near-duplicate control: keep bounded rows per label/template bucket.
    max_per_template = 20
    working = (
        working.sort_values(by=[target_col, "template_signature", "canonical_url"])
        .groupby([target_col, "template_signature"], as_index=False, group_keys=False)
        .head(max_per_template)
        .copy()
    )

    LOGGER.info("Cleaning complete | rows: %d -> %d", original_rows, len(working))
    LOGGER.info("Removed invalid targets: %d", original_rows - before_dedup)
    LOGGER.info("Removed canonical duplicates / template overflow: %d", before_dedup - len(working))
    return working


def build_feature_frame(df: pd.DataFrame, url_col: str) -> pd.DataFrame:
    feature_df = df[url_col].apply(extract_features).apply(pd.Series)
    return pd.concat([df.reset_index(drop=True), feature_df.reset_index(drop=True)], axis=1)


def get_feature_columns(df: pd.DataFrame) -> Tuple[List[str], List[str]]:
    numeric_features = [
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
        "redirect_param_count",
        "embedded_url_count",
        "external_embedded_count",
        "brand_match_count",
        "oauth_param_count",
        "suspicious_path_keyword_hits",
        "shortener_slug_length",
        "path_length_sat",
        "query_length_sat",
        "path_depth_sat",
        "num_params_sat",
        "slash_count_sat",
        "equal_count_sat",
    ]
    binary_features = [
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
        "same_brand_or_trusted_redirect",
        "trusted_subdomain_deep_path",
        "trusted_auth_pattern",
        "shortener_with_benign_tracking",
        "cloud_host_without_brand_abuse",
        "root_only_phish_like",
        "low_signal_phish_pattern",
        "no_keyword_but_suspicious_root",
        "suspicious_tld_root_only",
        "brandlike_hyphen_root",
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
    numeric_features = [col for col in numeric_features if col in df.columns]
    binary_features = [col for col in binary_features if col in df.columns]
    return numeric_features, binary_features


def cast_feature_dtypes(df: pd.DataFrame, numeric_features: Sequence[str], binary_features: Sequence[str]) -> pd.DataFrame:
    working = df.copy()
    for col in numeric_features:
        working[col] = pd.to_numeric(working[col], errors="coerce").fillna(0.0).astype("float64")
    for col in binary_features:
        working[col] = pd.to_numeric(working[col], errors="coerce").fillna(0).astype("int8")
    return working


def apply_outlier_handling(
    df: pd.DataFrame,
    strategy: str = "none",
    threshold: Optional[float] = None,
) -> Tuple[pd.DataFrame, float, int]:
    if strategy == "none":
        return df.copy(), float("nan") if threshold is None else float(threshold), 0

    working = df.copy()
    lengths = working["url_length"].astype(float)
    if threshold is None:
        q1 = lengths.quantile(0.25)
        q3 = lengths.quantile(0.75)
        iqr = q3 - q1
        threshold = float(max(q3 + 1.5 * iqr, lengths.quantile(0.995)))

    if strategy == "clip":
        impacted = int((working["url_length"] > threshold).sum())
        working["url_length"] = working["url_length"].clip(upper=threshold)
        return working, threshold, impacted

    if strategy == "filter":
        before_rows = len(working)
        working = working[working["url_length"] <= threshold].copy()
        return working, threshold, before_rows - len(working)

    raise ValueError(f"Unsupported outlier strategy: {strategy}")


def split_and_scale(
    df: pd.DataFrame,
    feature_cols: List[str],
    numeric_features: List[str],
    target_col: str,
    test_size: float,
    random_state: int,
    split_mode: str = "random",
    group_col: Optional[str] = None,
    source_col: Optional[str] = None,
    search_trials: int = 120,
) -> Tuple[pd.DataFrame, pd.DataFrame, StandardScaler]:
    model_df = df[feature_cols + [target_col]].copy()
    work_df = df.copy()

    def build_component_groups(frame: pd.DataFrame, domain_column: str, pattern_column: str) -> pd.Series:
        parent: Dict[str, str] = {}

        def find(x: str) -> str:
            root = parent.setdefault(x, x)
            if root != x:
                parent[x] = find(root)
            return parent[x]

        def union(a: str, b: str) -> None:
            ra = find(a)
            rb = find(b)
            if ra != rb:
                parent[rb] = ra

        domain_nodes = frame[domain_column].fillna("__missing__").astype(str)
        pattern_nodes = frame[pattern_column].fillna("__missing__").astype(str)
        for d_val, p_val in zip(domain_nodes, pattern_nodes):
            d_node = f"d::{d_val}"
            p_node = f"p::{p_val}"
            union(d_node, p_node)

        comp_ids = []
        for d_val in domain_nodes:
            comp_ids.append(find(f"d::{d_val}"))
        return pd.Series(comp_ids, index=frame.index, name="split_component")

    def split_objective(train_index: pd.Index, test_index: pd.Index) -> float:
        total_count = len(work_df)
        test_frac = (len(test_index) / total_count) if total_count else 0.0
        size_gap = abs(test_frac - test_size)

        train_target = work_df.loc[train_index, target_col].astype(float)
        test_target = work_df.loc[test_index, target_col].astype(float)
        class_gap = abs(train_target.mean() - test_target.mean()) if len(train_target) and len(test_target) else 1.0

        max_source_gap = 0.0
        if source_col and source_col in work_df.columns:
            train_src = work_df.loc[train_index, source_col].astype(str).value_counts(normalize=True)
            test_src = work_df.loc[test_index, source_col].astype(str).value_counts(normalize=True)
            src_df = pd.concat([train_src.rename("train"), test_src.rename("test")], axis=1).fillna(0.0)
            if not src_df.empty:
                max_source_gap = float((src_df["train"] - src_df["test"]).abs().max())

        # Keep test size close, reduce class/source drift.
        return 2.0 * class_gap + 1.5 * max_source_gap + 0.8 * size_gap

    if split_mode == "group" and group_col and group_col in work_df.columns:
        if "pattern_hash" in work_df.columns:
            component_groups = build_component_groups(work_df, group_col, "pattern_hash")
            work_df["split_component"] = component_groups
        else:
            work_df["split_component"] = work_df[group_col].fillna("__missing__").astype(str)

        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
        best_score = float("inf")
        best_train_idx: Optional[pd.Index] = None
        best_test_idx: Optional[pd.Index] = None

        trials = max(10, int(search_trials))
        for trial in range(trials):
            seed = random_state + trial
            splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
            train_arr, test_arr = next(splitter.split(work_df, groups=work_df["split_component"]))
            trial_train = work_df.index[train_arr]
            trial_test = work_df.index[test_arr]
            score = split_objective(trial_train, trial_test)
            if score < best_score:
                best_score = score
                best_train_idx = trial_train
                best_test_idx = trial_test

        if best_train_idx is None or best_test_idx is None:
            raise RuntimeError("Failed to find valid group split candidate.")

        train_idx = best_train_idx
        test_idx = best_test_idx
        LOGGER.info("Best split score: %.6f (trials=%d)", best_score, trials)

        # Hard checks for leakage constraints.
        train_domains = set(work_df.loc[train_idx, group_col].astype(str))
        test_domains = set(work_df.loc[test_idx, group_col].astype(str))
        if train_domains & test_domains:
            raise RuntimeError("Domain leakage detected after split.")
        if "pattern_hash" in work_df.columns:
            train_patterns = set(work_df.loc[train_idx, "pattern_hash"].astype(str))
            test_patterns = set(work_df.loc[test_idx, "pattern_hash"].astype(str))
            if train_patterns & test_patterns:
                raise RuntimeError("Template leakage detected after split.")

        train_df = model_df.loc[train_idx].copy()
        test_df = model_df.loc[test_idx].copy()
    else:
        stratify = model_df[target_col] if model_df[target_col].nunique(dropna=True) > 1 else None
        train_df, test_df = train_test_split(
            model_df,
            test_size=test_size,
            random_state=random_state,
            stratify=stratify,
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
    source_column: Optional[str] = "source",
    outlier_strategy: str = "none",
    outlier_threshold: Optional[float] = None,
    test_size: float = 0.2,
    random_state: int = 42,
    split_mode: str = "group",
    group_column: str = "domain_group",
    split_search_trials: int = 120,
) -> Dict[str, Path]:
    LOGGER.info("Loading data from %s", input_csv)
    df = pd.read_csv(input_csv)
    url_col = infer_url_column(df, url_column)
    target_col = infer_target_column(df, target_column)
    if target_col is None:
        raise ValueError("Binary target column is required for the new pipeline.")

    cleaned = clean_dataset(df, url_col, target_col)
    featured = build_feature_frame(cleaned, url_col)
    if group_column not in featured.columns:
        featured[group_column] = featured[url_col].map(extract_group_key)
    if "pattern_hash" not in featured.columns:
        featured["pattern_hash"] = featured[url_col].map(extract_pattern_hash)

    numeric_features, binary_features = get_feature_columns(featured)
    featured = cast_feature_dtypes(featured, numeric_features, binary_features)
    featured, used_threshold, impacted_rows = apply_outlier_handling(
        featured,
        strategy=outlier_strategy,
        threshold=outlier_threshold,
    )
    LOGGER.info(
        "Outlier handling | strategy=%s threshold=%s impacted_rows=%d remaining_rows=%d",
        outlier_strategy,
        "nan" if math.isnan(used_threshold) else f"{used_threshold:.2f}",
        impacted_rows,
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
        split_mode=split_mode,
        group_col=group_column,
        source_col=source_column,
        search_trials=split_search_trials,
    )

    processed_cols = [col for col in [url_col, source_column, target_col, group_column] if col and col in featured.columns] + feature_cols
    processed_base = featured[processed_cols].copy()
    train_keys = set(train_df.index)
    processed_base["split"] = ["train" if idx in train_keys else "test" for idx in processed_base.index]

    output_dir.mkdir(parents=True, exist_ok=True)
    processed_path = output_dir / "processed_dataset_new.csv"
    train_path = output_dir / "train_new.csv"
    test_path = output_dir / "test_new.csv"

    processed_base.to_csv(processed_path, index=False)
    train_df.to_csv(train_path, index=False)
    test_df.to_csv(test_path, index=False)

    LOGGER.info("Saved processed dataset to %s", processed_path)
    LOGGER.info("Saved train split to %s", train_path)
    LOGGER.info("Saved test split to %s", test_path)
    LOGGER.info("Feature count: %d", len(feature_cols))
    LOGGER.info("Split mode: %s", split_mode)
    if source_column and source_column in featured.columns:
        source_table = pd.crosstab(processed_base[source_column], processed_base[target_col], normalize="columns")
        LOGGER.info("Source-by-target ratio (full):\n%s", source_table.to_string())
    return {"processed": processed_path, "train": train_path, "test": test_path}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="New preprocessing pipeline aligned to generalized URL-only detection.")
    parser.add_argument("--input", type=Path, default=Path("data/combined_binary_urls_new.csv"))
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--url-column", type=str, default="url")
    parser.add_argument("--target-column", type=str, default="target")
    parser.add_argument("--source-column", type=str, default="source")
    parser.add_argument("--outlier-strategy", choices=["none", "clip", "filter"], default="none")
    parser.add_argument("--outlier-threshold", type=float, default=None)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--split-mode", choices=["random", "group"], default="group")
    parser.add_argument("--group-column", type=str, default="domain_group")
    parser.add_argument("--split-search-trials", type=int, default=120)
    parser.add_argument("--log-level", type=str, default="INFO")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    setup_logging(args.log_level)
    run_pipeline(
        input_csv=args.input,
        output_dir=args.output_dir,
        url_column=args.url_column,
        target_column=args.target_column,
        source_column=args.source_column,
        outlier_strategy=args.outlier_strategy,
        outlier_threshold=args.outlier_threshold,
        test_size=args.test_size,
        random_state=args.random_state,
        split_mode=args.split_mode,
        group_column=args.group_column,
        split_search_trials=args.split_search_trials,
    )


if __name__ == "__main__":
    main()
