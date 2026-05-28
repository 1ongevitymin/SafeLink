#!/usr/bin/env python3
"""Build the generalized URL-only phishing dataset with richer legitimate URLs."""

from __future__ import annotations

import argparse
import logging
import random
import re
import string
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

from preprocessing_pipeline_new import (
    canonicalize_url_for_dedup,
    clean_url_value,
    extract_template_signature,
    extract_registrable_domain,
    extract_url_semantic_signals,
    is_shortener_host,
    run_pipeline,
    setup_logging,
)


LOGGER = logging.getLogger("build_binary_dataset_new")
SEARCH_TERMS = ["support", "pricing", "security", "docs", "account", "help", "status", "developer", "cloud"]
SAFE_SLUGS = ["getting-started", "security-center", "account-settings", "platform-overview", "release-notes"]
SAFE_LANGS = ["en", "en-us", "ko", "ja"]
SUBDOMAIN_PREFIXES = ["www", "app", "docs", "support", "help", "portal", "m"]
LEGIT_SHORTENER_HOSTS = ["bit.ly", "tinyurl.com", "t.co", "rb.gy", "ow.ly"]
CLOUD_SUFFIXES = [
    "vercel.app",
    "netlify.app",
    "github.io",
    "pages.dev",
    "workers.dev",
    "firebaseapp.com",
    "web.app",
]
TRUSTED_AUTH_HOSTS = [
    "accounts.google.com",
    "login.microsoftonline.com",
    "appleid.apple.com",
    "github.com",
    "www.paypal.com",
    "login.naver.com",
]
TRUSTED_STATUS_SUBDOMAINS = ["status", "support", "docs", "portal", "help"]
BRAND_TOKENS = ["paypal", "microsoft", "appleid", "github", "amazon", "bankofamerica", "netflix"]
SUSPICIOUS_TLDS = ["top", "cfd", "site", "sbs", "xyz", "click", "icu"]


def random_slug(rng: random.Random, min_length: int = 6, max_length: int = 9) -> str:
    alphabet = string.ascii_letters + string.digits
    size = rng.randint(min_length, max_length)
    return "".join(rng.choice(alphabet) for _ in range(size))


def random_domain_token(rng: random.Random, min_length: int = 5, max_length: int = 10) -> str:
    alphabet = string.ascii_lowercase + string.digits
    size = rng.randint(min_length, max_length)
    return "".join(rng.choice(alphabet) for _ in range(size))


def generate_hard_negative_samples(
    curated_df: pd.DataFrame,
    target_per_group: int,
    random_state: int,
) -> pd.DataFrame:
    rng = random.Random(random_state + 17)
    roots = []
    if not curated_df.empty:
        roots = sorted(
            {
                extract_registrable_domain(urlparse(url).hostname or "")
                for url in curated_df["url"].dropna().astype(str)
            }
        )
    if not roots:
        roots = ["google.com", "microsoft.com", "github.com", "openai.com", "apple.com", "amazon.com", "paypal.com"]

    rows: list[dict[str, str]] = []

    for _ in range(target_per_group):
        root = rng.choice(roots)
        host = rng.choice(TRUSTED_AUTH_HOSTS)
        rows.append(
            {
                "url": f"https://{host}/account/session/{random_slug(rng,4,7)}?prompt=login&hl=en&flow={random_slug(rng,3,5)}",
                "origin_source": "hardneg_trusted_auth_pattern",
            }
        )
        rows.append(
            {
                "url": f"https://www.{root}/search/{random_slug(rng,4,6)}?q={rng.choice(SEARCH_TERMS)}&src=web&lang=en",
                "origin_source": "hardneg_trusted_search_query",
            }
        )
        rows.append(
            {
                "url": f"https://{rng.choice(TRUSTED_STATUS_SUBDOMAINS)}.{root}/overview/{random_slug(rng,4,7)}/{rng.randint(10,999)}",
                "origin_source": "hardneg_status_subdomain_overview",
            }
        )
        rows.append(
            {
                "url": f"https://accounts.{root}/signin?continue=https%3A%2F%2F{root}%2Fdashboard%3Fview%3D{random_slug(rng,3,5)}",
                "origin_source": "hardneg_same_site_redirect",
            }
        )
        brand_family_target = rng.choice(["google.com", "youtube.com", "microsoft.com", "office.com", "apple.com", "icloud.com"])
        rows.append(
            {
                "url": f"https://login.{root}/oauth/authorize?client_id={random_slug(rng,12,18)}&redirect_uri=https%3A%2F%2F{brand_family_target}%2Fauth%2Fcb&response_type=code&scope=openid",
                "origin_source": "hardneg_same_brand_family_redirect",
            }
        )
        rows.append(
            {
                "url": f"https://docs-{random_slug(rng,3,6)}.{rng.choice(CLOUD_SUFFIXES)}/release/{random_slug(rng,4,7)}?notes={random_slug(rng,3,5)}",
                "origin_source": "hardneg_legit_cloud_docs_release",
            }
        )
        short_host = rng.choice(LEGIT_SHORTENER_HOSTS)
        rows.append(
            {
                "url": f"https://{short_host}/{random_slug(rng,7,11)}",
                "origin_source": "hardneg_shortener_plain",
            }
        )
        rows.append(
            {
                "url": f"https://{short_host}/{random_slug(rng,7,11)}?utm_source=email&utm_campaign={random_slug(rng,4,6)}",
                "origin_source": "hardneg_shortener_tracking",
            }
        )
        rows.append(
            {
                "url": f"https://auth.{root}/oauth2/v2.0/authorize?client_id={random_slug(rng,14,20)}&redirect_uri=https%3A%2F%2F{root}%2Fcallback&response_type=code&scope=openid%20profile",
                "origin_source": "hardneg_oauth_authorize",
            }
        )
        rows.append(
            {
                "url": (
                    f"https://{rng.choice(['docs','support','api','portal'])}.{root}/"
                    f"{random_slug(rng,3,5)}/{random_slug(rng,3,5)}/{random_slug(rng,3,5)}"
                    f"?lang=en&tab={random_slug(rng,3,4)}&view={random_slug(rng,3,4)}"
                ),
                "origin_source": "hardneg_trusted_subdomain_deep_path",
            }
        )
        rows.append(
            {
                "url": f"https://www.{root}/search/advanced?query={random_slug(rng,18,26)}&sort=relevance&page={rng.randint(1,9)}",
                "origin_source": "hardneg_long_query_params",
            }
        )

    frame = pd.DataFrame(rows)
    frame["url"] = frame["url"].map(clean_url_value)
    frame = frame.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    frame["target"] = 0
    frame["source"] = frame["url"].map(categorize_behavior_source)
    return frame.reset_index(drop=True)


def generate_hard_positive_samples(target_per_group: int, random_state: int) -> pd.DataFrame:
    rng = random.Random(random_state + 29)
    rows: list[dict[str, str]] = []

    for _ in range(target_per_group):
        brand = rng.choice(BRAND_TOKENS)
        tld = rng.choice(SUSPICIOUS_TLDS)

        rows.append({"url": f"https://{brand}-{random_domain_token(rng,4,6)}.{tld}", "origin_source": "hardpos_root_only_phish"})
        rows.append({"url": f"https://{brand}-{random_domain_token(rng,4,6)}.{tld}/{random_slug(rng,4,6)}", "origin_source": "hardpos_no_query_page"})
        rows.append({"url": f"https://{brand}-{random_domain_token(rng,3,5)}-{random_domain_token(rng,3,4)}.{tld}", "origin_source": "hardpos_brandlike_hyphen_root"})
        rows.append({"url": f"https://{brand[:-1] if len(brand)>4 else brand}{random_domain_token(rng,2,3)}.{tld}", "origin_source": "hardpos_typo_domain_root"})
        rows.append({"url": f"https://{random_domain_token(rng,3,4)}.{tld}/{rng.randint(1,999)}", "origin_source": "hardpos_short_domain_numeric_path"})
        rows.append({"url": f"https://{random_domain_token(rng,5,7)}.{tld}/{random_slug(rng,3,4)}", "origin_source": "hardpos_no_keyword_phish"})
        rows.append({"url": f"https://{random_domain_token(rng,5,7)}.{tld}", "origin_source": "hardpos_low_signal_root"})
        rows.append({"url": f"https://{random_domain_token(rng,5,7)}.{tld}/home", "origin_source": "hardpos_low_pathdepth_page"})
        rows.append({"url": f"https://{random_domain_token(rng,5,7)}.{tld}/account", "origin_source": "hardpos_credential_lure_root"})

    frame = pd.DataFrame(rows)
    frame["url"] = frame["url"].map(clean_url_value)
    frame = frame.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    frame["target"] = 1
    frame["source"] = frame["url"].map(categorize_behavior_source)
    return frame.reset_index(drop=True)


def categorize_behavior_source(url: str) -> str:
    semantic = extract_url_semantic_signals(url)
    host = str(semantic["host"])
    path = str(semantic["path"]).lower()
    query = str(semantic["query"]).lower()
    text = f"{host} {path} {query}"

    if int(semantic["shortener_host"]):
        return "behavior_shortener"
    if int(semantic["is_cloud_hosted"]):
        return "behavior_cloud"
    if int(semantic["has_external_redirect"]):
        return "behavior_redirect_external"
    if int(semantic["has_same_root_redirect"]) or int(semantic["has_same_brand_family_redirect"]):
        return "behavior_redirect_same_family"
    if any(token in text for token in ["login", "signin", "auth", "oauth", "account", "session"]):
        return "behavior_auth"
    if query:
        return "behavior_query"
    if path not in {"", "/"}:
        return "behavior_path"
    return "behavior_root"


def apply_two_stage_dedup(df: pd.DataFrame, template_cap: int = 25) -> pd.DataFrame:
    working = df.copy()
    working["canonical_url"] = working["url"].map(canonicalize_url_for_dedup)
    working["template_signature"] = working["url"].map(extract_template_signature)
    working = working.drop_duplicates(subset=["canonical_url"], keep="first").copy()
    working = (
        working.sort_values(by=["target", "template_signature", "canonical_url"])
        .groupby(["target", "template_signature"], as_index=False, group_keys=False)
        .head(template_cap)
        .copy()
    )
    return working.reset_index(drop=True)


def _is_cloud_host(host: str) -> bool:
    host = host.lower()
    return any(host == suffix or host.endswith(f".{suffix}") for suffix in CLOUD_SUFFIXES)


def _build_eval_rows(
    combined_canon: set[str],
    combined_templates: set[str],
    random_state: int,
) -> pd.DataFrame:
    rng = random.Random(random_state)
    rows: list[dict[str, object]] = []
    seen_canon: set[str] = set()
    seen_templates: set[str] = set()

    quotas = {
        "legit_cloud": 20,
        "legit_same_site_redirect": 20,
        "legit_shortener": 20,
        "legit_auth": 18,
        "legit_query": 18,
        "legit_subdomain": 16,
        "legit_root": 16,
        "legit_oauth": 16,
        "legit_deep_query": 16,
        "phish_cloud": 20,
        "phish_shortener": 20,
        "phish_punycode": 18,
        "phish_ip": 18,
        "phish_brand_spoof": 20,
        "phish_redirect": 20,
        "phish_low_signal_root": 18,
        "phish_no_keyword_root": 18,
    }

    legit_cloud_hosts = ["docs-product.vercel.app", "status-edge.netlify.app", "portal-notes.github.io", "support-site.pages.dev"]
    legit_roots = ["google.com", "microsoft.com", "github.com", "openai.com", "apple.com", "amazon.com"]
    phish_cloud_hosts = ["secure-checker.vercel.app", "account-reset.netlify.app", "signin-center.pages.dev", "verify-web.github.io"]
    phish_brand_tokens = ["paypal", "microsoft", "appleid", "bankofamerica", "amazon", "github"]
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "rb.gy", "ow.ly"]

    def maybe_add(category: str, url: str, expected: int) -> bool:
        clean = clean_url_value(url)
        if clean is None:
            return False
        canon = canonicalize_url_for_dedup(clean)
        templ = extract_template_signature(clean)
        if canon in combined_canon or canon in seen_canon:
            return False
        if templ in combined_templates or templ in seen_templates:
            return False
        rows.append({"category": category, "url": clean, "expected": expected})
        seen_canon.add(canon)
        seen_templates.add(templ)
        return True

    def maybe_add_relaxed(category: str, url: str, expected: int) -> bool:
        clean = clean_url_value(url)
        if clean is None:
            return False
        canon = canonicalize_url_for_dedup(clean)
        templ = extract_template_signature(clean)
        if canon in combined_canon or canon in seen_canon:
            return False
        if templ in seen_templates:
            return False
        rows.append({"category": category, "url": clean, "expected": expected})
        seen_canon.add(canon)
        seen_templates.add(templ)
        return True

    def fill_category(category: str, expected: int, quota: int, make_url) -> None:
        count = 0
        attempts = 0
        max_attempts = quota * 800
        while count < quota and attempts < max_attempts:
            attempts += 1
            if maybe_add(category, make_url(), expected):
                count += 1
        if count < quota:
            relaxed_attempts = 0
            max_relaxed = quota * 800
            while count < quota and relaxed_attempts < max_relaxed:
                relaxed_attempts += 1
                if maybe_add_relaxed(category, make_url(), expected):
                    count += 1
        if count < quota:
            LOGGER.warning("Eval category '%s' underfilled: target=%d got=%d", category, quota, count)

    fill_category(
        "legit_cloud",
        0,
        quotas["legit_cloud"],
        lambda: (
            f"https://{rng.choice(legit_cloud_hosts)}/release/{rng.choice(['notes','status','guide'])}/{random_slug(rng,4,7)}"
            f"?{random_slug(rng,3,5)}={random_slug(rng,4,6)}&lang=en"
        ),
    )
    fill_category(
        "legit_same_site_redirect",
        0,
        quotas["legit_same_site_redirect"],
        lambda: (
            f"https://accounts.{rng.choice(legit_roots)}/signin"
            f"?continue=https%3A%2F%2F{rng.choice(legit_roots)}%2Fdashboard%3F{random_slug(rng,3,4)}%3D{random_slug(rng,4,6)}"
            f"&{random_slug(rng,3,4)}=1"
        ),
    )
    fill_category(
        "legit_shortener",
        0,
        quotas["legit_shortener"],
        lambda: f"https://{rng.choice(shorteners)}/{random_slug(rng, 7, 12)}",
    )
    fill_category(
        "legit_auth",
        0,
        quotas["legit_auth"],
        lambda: (
            f"https://login.{rng.choice(legit_roots)}/account/session/{random_slug(rng,3,5)}"
            f"?prompt=login&{random_slug(rng,3,4)}={random_slug(rng,4,6)}"
        ),
    )
    fill_category(
        "legit_query",
        0,
        quotas["legit_query"],
        lambda: (
            f"https://www.{rng.choice(legit_roots)}/search/{random_slug(rng,3,5)}"
            f"?q={rng.choice(['docs','pricing','status','security','roadmap'])}&{random_slug(rng,3,4)}={random_slug(rng,4,6)}"
        ),
    )
    fill_category(
        "legit_subdomain",
        0,
        quotas["legit_subdomain"],
        lambda: (
            f"https://{rng.choice(['docs','support','status','help'])}.{rng.choice(legit_roots)}"
            f"/overview/{random_slug(rng,3,5)}/{rng.randint(10,99)}"
        ),
    )
    fill_category("legit_root", 0, quotas["legit_root"], lambda: f"https://{rng.choice(legit_roots)}/{random_slug(rng,3,5)}")
    fill_category(
        "legit_oauth",
        0,
        quotas["legit_oauth"],
        lambda: (
            f"https://auth.{rng.choice(legit_roots)}/oauth2/{rng.choice(['authorize','v2/authorize','consent'])}"
            f"?client_id={random_slug(rng,12,16)}&redirect_uri=https%3A%2F%2F{rng.choice(legit_roots)}%2Fcallback"
            f"&response_type=code&scope=openid&{random_slug(rng,3,4)}={random_slug(rng,3,5)}"
        ),
    )
    fill_category(
        "legit_deep_query",
        0,
        quotas["legit_deep_query"],
        lambda: (
            f"https://{rng.choice(['docs','support','portal'])}.{rng.choice(legit_roots)}/{random_slug(rng,3,5)}/{random_slug(rng,3,5)}"
            f"?query={random_slug(rng,18,24)}&view={random_slug(rng,4,6)}&page={rng.randint(1,9)}"
        ),
    )

    fill_category(
        "phish_cloud",
        1,
        quotas["phish_cloud"],
        lambda: (
            f"https://{rng.choice(phish_cloud_hosts)}/{rng.choice(phish_brand_tokens)}/login/{random_slug(rng,3,5)}"
            f"?{random_slug(rng,3,4)}={random_slug(rng,5,8)}"
        ),
    )
    fill_category(
        "phish_shortener",
        1,
        quotas["phish_shortener"],
        lambda: (
            f"https://{rng.choice(shorteners)}/{rng.choice(phish_brand_tokens)}/{random_slug(rng, 5, 7)}"
            f"?{rng.choice(['dest','jump','go','next'])}{rng.randint(1,7)}={random_slug(rng,4,6)}"
        ),
    )
    fill_category(
        "phish_punycode",
        1,
        quotas["phish_punycode"],
        lambda: f"https://xn--{rng.choice(phish_brand_tokens)}{rng.randint(100,999)}-kva.com/login/{random_slug(rng,4,6)}",
    )
    fill_category(
        "phish_ip",
        1,
        quotas["phish_ip"],
        lambda: (
            f"http://{rng.randint(23,223)}.{rng.randint(1,254)}.{rng.randint(1,254)}.{rng.randint(1,254)}"
            f"/signin/update/{random_slug(rng,4,6)}?session={random_slug(rng, 8, 12)}"
        ),
    )
    fill_category(
        "phish_brand_spoof",
        1,
        quotas["phish_brand_spoof"],
        lambda: f"https://{rng.choice(phish_brand_tokens)}-secure-{random_slug(rng, 5, 8)}.com/account/{random_slug(rng,4,6)}",
    )
    fill_category(
        "phish_redirect",
        1,
        quotas["phish_redirect"],
        lambda: (
            f"https://{rng.choice(phish_brand_tokens)}-gateway-{random_slug(rng, 5, 8)}.site/login/{random_slug(rng,3,5)}"
            f"?redirect_uri=https%3A%2F%2Fevil.example%2F{random_slug(rng)}&{random_slug(rng,3,4)}=1"
        ),
    )
    fill_category(
        "phish_low_signal_root",
        1,
        quotas["phish_low_signal_root"],
        lambda: f"https://{random_domain_token(rng,5,7)}.{rng.choice(SUSPICIOUS_TLDS)}",
    )
    fill_category(
        "phish_no_keyword_root",
        1,
        quotas["phish_no_keyword_root"],
        lambda: f"https://{random_domain_token(rng,4,6)}-{random_domain_token(rng,3,4)}.{rng.choice(SUSPICIOUS_TLDS)}/{random_slug(rng,3,4)}",
    )

    eval_df = pd.DataFrame(rows)
    eval_df = eval_df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    return eval_df


def rebuild_eval_dataset(eval_csv: Path, combined_df: pd.DataFrame, random_state: int) -> Path:
    combined_canon = set(combined_df["url"].map(canonicalize_url_for_dedup))
    combined_templates = set(combined_df["url"].map(extract_template_signature))
    eval_df = _build_eval_rows(combined_canon, combined_templates, random_state=random_state)
    eval_csv.parent.mkdir(parents=True, exist_ok=True)
    eval_df.to_csv(eval_csv, index=False)
    LOGGER.info("Saved eval dataset to %s", eval_csv)
    LOGGER.info("Eval rows: %d", len(eval_df))
    LOGGER.info("Eval category counts:\n%s", eval_df["category"].value_counts().to_string())
    return eval_csv


def load_phishing_sources(data_dir: Path, hard_positive_per_group: int, random_state: int) -> pd.DataFrame:
    phish_dir = data_dir / "phishing"

    phishtank = pd.read_csv(phish_dir / "phishtank.csv", usecols=["url", "target"])
    phishtank = phishtank[phishtank["target"] != "Other"]  # Other 52,871건 제거
    phishtank = phishtank[["url"]].copy()
    phishtank["target"] = 1
    phishtank["origin_source"] = "phishtank"

    with open(phish_dir / "openphish_feed.txt", "r", encoding="utf-8", errors="ignore") as handle:
        openphish_urls = [line.strip() for line in handle if line.strip()]
    openphish = pd.DataFrame({"url": openphish_urls})
    openphish["target"] = 1
    openphish["origin_source"] = "openphish"

    phiusiil = pd.read_csv(phish_dir / "phiusiil_phishing.csv")
    phiusiil = phiusiil[["url"]].copy()
    phiusiil["target"] = 1
    phiusiil["origin_source"] = "phiusiil"

    phish = pd.concat([phishtank, openphish, phiusiil], ignore_index=True)
    phish["url"] = phish["url"].map(clean_url_value)
    phish = phish.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    phish["source"] = phish["url"].map(categorize_behavior_source)

    hard_pos = generate_hard_positive_samples(
        target_per_group=max(1, int(hard_positive_per_group)),
        random_state=random_state,
    )
    phish = pd.concat([phish, hard_pos], ignore_index=True)
    phish = phish.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    LOGGER.info("Hard positive samples added: %d", len(hard_pos))
    LOGGER.info("Hard positive pattern counts:\n%s", hard_pos["origin_source"].value_counts().to_string())
    return phish


def load_top_legit_domains(data_dir: Path) -> pd.DataFrame:
    normal_dir = data_dir / "normal"

    majestic = pd.read_csv(normal_dir / "majestic_million.csv", usecols=["Domain"])
    majestic = majestic.rename(columns={"Domain": "domain"})
    majestic["origin_source"] = "majestic"

    tranco = pd.read_csv(normal_dir / "tranco_top_1m.csv", header=None, names=["rank", "domain"], nrows=500000)
    tranco = tranco[["domain"]]
    tranco["origin_source"] = "tranco"

    umbrella = pd.read_csv(normal_dir / "umbrella_top_1m.csv", header=None, names=["rank", "domain"], nrows=500000)
    umbrella = umbrella[["domain"]]
    umbrella["origin_source"] = "umbrella"

    domains = pd.concat([majestic, tranco, umbrella], ignore_index=True)
    domains["domain"] = domains["domain"].astype(str).str.strip().str.lower()
    domains = domains[domains["domain"].ne("")].drop_duplicates(subset=["domain"], keep="first").copy()
    return domains.reset_index(drop=True)


def load_curated_legitimate_urls(curated_legit_csv: Path) -> pd.DataFrame:
    if not curated_legit_csv.exists():
        return pd.DataFrame(columns=["url", "origin_source", "source"])

    df = pd.read_csv(curated_legit_csv)
    if "url" not in df.columns:
        return pd.DataFrame(columns=["url", "origin_source", "source"])

    df = df[["url"]].copy()
    df["url"] = df["url"].map(clean_url_value)
    df = df.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    df["origin_source"] = "legit_curated"
    df["source"] = df["url"].map(categorize_behavior_source)
    return df.reset_index(drop=True)


def generate_generic_legit_urls(domains: pd.DataFrame, target_rows: int, random_state: int) -> pd.DataFrame:
    rng = random.Random(random_state)
    rows = []
    domain_records = domains.to_dict(orient="records")
    while len(rows) < target_rows and domain_records:
        item = domain_records[rng.randrange(len(domain_records))]
        domain = item["domain"]
        source = item["origin_source"]
        rows.extend(
            [
                {"url": f"https://{domain}", "origin_source": f"{source}_root"},
                {"url": f"https://www.{domain}/", "origin_source": f"{source}_www"},
                {"url": f"https://www.{domain}/search?q={rng.choice(SEARCH_TERMS)}", "origin_source": f"{source}_query"},
                {"url": f"https://{domain}/{rng.choice(['about', 'help', 'docs', 'products'])}", "origin_source": f"{source}_path"},
                {
                    "url": f"https://{rng.choice(SUBDOMAIN_PREFIXES)}.{domain}/{rng.choice(SAFE_SLUGS)}?lang={rng.choice(SAFE_LANGS)}",
                    "origin_source": f"{source}_subdomain",
                },
            ]
        )
    legit = pd.DataFrame(rows)
    legit["url"] = legit["url"].map(clean_url_value)
    legit = legit.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    legit["source"] = legit["url"].map(categorize_behavior_source)
    return legit.head(target_rows).reset_index(drop=True)


def generate_curated_legit_variants(curated_df: pd.DataFrame, target_rows: int, random_state: int) -> pd.DataFrame:
    if curated_df.empty or target_rows <= 0:
        return pd.DataFrame(columns=["url", "origin_source", "source"])

    rng = random.Random(random_state)
    by_root: dict[str, list[str]] = {}
    for url in curated_df["url"].tolist():
        host = urlparse(url).hostname or ""
        root = extract_registrable_domain(host)
        by_root.setdefault(root, []).append(url)

    roots = [root for root in by_root if root]
    rows = []
    while len(rows) < target_rows and roots:
        root = roots[rng.randrange(len(roots))]
        seed_url = by_root[root][rng.randrange(len(by_root[root]))]
        parsed = urlparse(seed_url)
        host = parsed.hostname or ""
        clean_host = host.lower()
        path = parsed.path or "/"

        if is_shortener_host(clean_host):
            rows.append({"url": f"https://{clean_host}/{random_slug(rng)}", "origin_source": "legit_shortener_synth"})
            continue

        if any(token in f"{clean_host}{path.lower()}" for token in ["login", "signin", "auth", "account", "oauth"]):
            same_root_target = f"https://{root}/{rng.choice(['account', 'security', 'help'])}"
            rows.extend(
                [
                    {"url": seed_url, "origin_source": "legit_curated_auth"},
                    {"url": f"https://{clean_host}{path}?hl={rng.choice(SAFE_LANGS)}", "origin_source": "legit_curated_auth"},
                    {
                        "url": f"https://{clean_host}{path}?continue={same_root_target}",
                        "origin_source": "legit_curated_auth_redirect",
                    },
                    {
                        "url": f"https://{clean_host}{path}?redirect_uri={same_root_target}&response_type=code&client_id={random_slug(rng, 10, 14)}",
                        "origin_source": "legit_curated_oauth",
                    },
                ]
            )
            continue

        rows.extend(
            [
                {"url": seed_url, "origin_source": "legit_curated"},
                {"url": f"https://{clean_host}{path.rstrip('/')}/", "origin_source": "legit_curated"},
                {"url": f"https://{clean_host}{path.rstrip('/')}?lang={rng.choice(SAFE_LANGS)}", "origin_source": "legit_curated_query"},
                {
                    "url": f"https://{clean_host}{path.rstrip('/')}/{rng.choice(SAFE_SLUGS)}?ref={rng.choice(['home', 'nav', 'docs'])}",
                    "origin_source": "legit_curated_path",
                },
            ]
        )

    legit = pd.DataFrame(rows)
    legit["url"] = legit["url"].map(clean_url_value)
    legit = legit.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    legit["source"] = legit["url"].map(categorize_behavior_source)
    return legit.head(target_rows).reset_index(drop=True)


def generate_legit_shortener_urls(target_rows: int, random_state: int) -> pd.DataFrame:
    if target_rows <= 0:
        return pd.DataFrame(columns=["url", "origin_source", "source"])

    rng = random.Random(random_state)
    rows = []
    while len(rows) < target_rows:
        host = LEGIT_SHORTENER_HOSTS[rng.randrange(len(LEGIT_SHORTENER_HOSTS))]
        rows.append({"url": f"https://{host}/{random_slug(rng)}", "origin_source": "legit_shortener_synth"})
    legit = pd.DataFrame(rows)
    legit["url"] = legit["url"].map(clean_url_value)
    legit = legit.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    legit["source"] = legit["url"].map(categorize_behavior_source)
    return legit.head(target_rows).reset_index(drop=True)


def load_legitimate_sources(
    data_dir: Path,
    max_legit: int,
    random_state: int,
    curated_legit_csv: Path,
    hard_negative_per_group: int,
) -> pd.DataFrame:
    domains = load_top_legit_domains(data_dir)
    curated = load_curated_legitimate_urls(curated_legit_csv)

    root_budget = int(max_legit * 0.45)
    generic_budget = int(max_legit * 0.30)
    shortener_budget = int(max_legit * 0.05)
    curated_budget = max_legit - root_budget - generic_budget - shortener_budget

    top_roots = domains.sample(n=min(len(domains), root_budget), random_state=random_state).copy()
    top_roots["url"] = "https://" + top_roots["domain"]
    top_roots["origin_source"] = top_roots["origin_source"] + "_root"
    top_roots = top_roots[["url", "origin_source"]]
    top_roots["source"] = top_roots["url"].map(categorize_behavior_source)

    generic_legit = generate_generic_legit_urls(domains, target_rows=max(generic_budget, 1), random_state=random_state)
    shortener_legit = generate_legit_shortener_urls(target_rows=max(shortener_budget, 1), random_state=random_state)
    curated_legit = generate_curated_legit_variants(
        curated,
        target_rows=max(curated_budget, len(curated)),
        random_state=random_state,
    )

    hard_neg = generate_hard_negative_samples(
        curated_df=curated,
        target_per_group=max(1, int(hard_negative_per_group)),
        random_state=random_state,
    )
    legit = pd.concat([top_roots, generic_legit, shortener_legit, curated, curated_legit, hard_neg], ignore_index=True)
    legit["url"] = legit["url"].map(clean_url_value)
    legit = legit.dropna(subset=["url"]).drop_duplicates(subset=["url"], keep="first").copy()
    legit["target"] = 0
    legit_n = min(len(legit), max_legit)
    legit = legit.sample(n=legit_n, random_state=random_state).reset_index(drop=True)
    LOGGER.info("Hard negative samples generated: %d", len(hard_neg))
    LOGGER.info("Hard negative pattern counts:\n%s", hard_neg["origin_source"].value_counts().to_string())
    return legit


def build_combined_dataset(
    data_dir: Path,
    output_csv: Path,
    max_legit: int,
    random_state: int,
    curated_legit_csv: Path,
    eval_csv: Path,
    hard_negative_per_group: int,
    hard_positive_per_group: int,
) -> Path:
    phish = load_phishing_sources(
        data_dir,
        hard_positive_per_group=hard_positive_per_group,
        random_state=random_state,
    )
    # 피싱 수에 맞춰 정상 데이터 자동 조정 (5:6 비율)
    auto_max_legit = int(len(phish) * 1.2)
    LOGGER.info("Phishing samples loaded: %d → auto max_legit set to %d (ratio 5:6)", len(phish), auto_max_legit)
    legit = load_legitimate_sources(
        data_dir,
        max_legit=auto_max_legit,
        random_state=random_state,
        curated_legit_csv=curated_legit_csv,
        hard_negative_per_group=hard_negative_per_group,
    )

    combined = pd.concat([phish, legit], ignore_index=True)
    combined = combined.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    combined = apply_two_stage_dedup(combined, template_cap=25)
    combined["source"] = combined["url"].map(categorize_behavior_source)

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    combined.to_csv(output_csv, index=False)
    rebuild_eval_dataset(eval_csv, combined_df=combined, random_state=random_state)

    LOGGER.info("Saved combined dataset to %s", output_csv)
    LOGGER.info("Total samples: %d", len(combined))
    LOGGER.info("Phish rows: %d", int((combined["target"] == 1).sum()))
    LOGGER.info("Legit rows: %d", int((combined["target"] == 0).sum()))
    LOGGER.info("Behavior source breakdown:\n%s", pd.crosstab(combined["source"], combined["target"]).to_string())
    if "origin_source" in combined.columns:
        LOGGER.info("Origin source breakdown:\n%s", pd.crosstab(combined["origin_source"], combined["target"]).to_string())
    return output_csv


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build generalized URL-only dataset and run the new preprocessing pipeline")
    parser.add_argument("--data-dir", type=Path, default=Path("data/sources"))
    parser.add_argument("--combined-csv", type=Path, default=Path("data/combined_binary_urls_new.csv"))
    parser.add_argument("--eval-csv", type=Path, default=Path("data/eval_urls_new.csv"))
    parser.add_argument("--curated-legit-csv", type=Path, default=Path("data/legit_curated_urls.csv"))
    parser.add_argument("--output-dir", type=Path, default=Path("data"))
    parser.add_argument("--max-legit", type=int, default=120000)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--split-mode", choices=["random", "group"], default="group")
    parser.add_argument("--split-search-trials", type=int, default=120)
    parser.add_argument("--hard-negative-per-group", type=int, default=260)
    parser.add_argument("--hard-positive-per-group", type=int, default=220)
    parser.add_argument("--outlier-strategy", choices=["none", "clip", "filter"], default="none")
    parser.add_argument("--outlier-threshold", type=float, default=None)
    parser.add_argument("--log-level", type=str, default="INFO")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    setup_logging(args.log_level)

    combined_csv = build_combined_dataset(
        data_dir=args.data_dir,
        output_csv=args.combined_csv,
        max_legit=args.max_legit,
        random_state=args.random_state,
        curated_legit_csv=args.curated_legit_csv,
        eval_csv=args.eval_csv,
        hard_negative_per_group=args.hard_negative_per_group,
        hard_positive_per_group=args.hard_positive_per_group,
    )

    run_pipeline(
        input_csv=combined_csv,
        output_dir=args.output_dir,
        url_column="url",
        target_column="target",
        source_column="source",
        outlier_strategy=args.outlier_strategy,
        outlier_threshold=args.outlier_threshold,
        test_size=args.test_size,
        random_state=args.random_state,
        split_mode=args.split_mode,
        split_search_trials=args.split_search_trials,
    )


if __name__ == "__main__":
    main()
