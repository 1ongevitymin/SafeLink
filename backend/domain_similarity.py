#!/usr/bin/env python3
"""
domain_similarity.py

Levenshtein 거리 기반 유사 도메인(룩얼라이크) 탐지 모듈.

탐지 대상:
  - 브랜드 도메인을 흉내낸 typosquatting (paypa1.com, g00gle.com 등)
  - 삽입/삭제/치환으로 만든 유사 도메인 (paypall.com, paypal-login.com 등)
  - 서브도메인에 브랜드를 숨긴 패턴 (paypal.evil.com 등)

사용 방법:
  단독 실행:
    python domain_similarity.py --url "https://paypa1.com/login"
    python domain_similarity.py --url-file urls.txt --threshold 0.85

  모듈 import:
    from domain_similarity import check_domain_similarity
    result = check_domain_similarity("https://paypa1.com/login")
"""

from __future__ import annotations

import argparse
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import pandas as pd

# 기존 파이프라인 유틸 재사용
from preprocessing_pipeline_new import (
    BRAND_ALIASES,
    BRAND_ROOTS,
    canonicalize_host,
    extract_registrable_domain,
    normalize_brand_token,
    tokenize_text,
)

# url_risk_rules에서 이미 만들어 둔 전체 브랜드 루트 셋 재사용
from url_risk_rules import _ALL_BRAND_ROOTS


# ---------------------------------------------------------------------------
# 상수
# ---------------------------------------------------------------------------

# 유사도 판정 임계값 (0~1, 높을수록 엄격)
DEFAULT_SIMILARITY_THRESHOLD = 0.85

# Levenshtein 거리 절대값 상한 (이 이상이면 유사하지 않다고 판단)
MAX_EDIT_DISTANCE = 3

# 브랜드별 공식 루트 도메인 (preprocessing_pipeline_new.py의 BRAND_ROOTS 그대로 사용)
BRAND_ROOT_DOMAINS: Dict[str, frozenset] = {
    brand: frozenset(roots) for brand, roots in BRAND_ROOTS.items()
}

# 숫자→문자 치환 역방향 (leet speak 정규화용)
# normalize_brand_token이 이미 0→o, 1→l 등을 처리하므로 여기서는 보조만
CONFUSABLE_PAIRS: List[Tuple[str, str]] = [
    ("rn", "m"),    # rn ↔ m
    ("cl", "d"),    # cl ↔ d
    ("vv", "w"),    # vv ↔ w
    ("i", "l"),     # i ↔ l  (payipal → paypal)
    ("l", "i"),     # l ↔ i
    ("u", "v"),     # u ↔ v  (payval → paypal)
    ("v", "u"),     # v ↔ u
    ("n", "m"),     # n ↔ m  (amazom → amazon)
    ("m", "n"),     # m ↔ n
    ("q", "g"),     # q ↔ g  (qoogle → google)
    ("g", "q"),     # g ↔ q
    ("c", "e"),     # c ↔ e
    ("e", "c"),     # e ↔ c
]

# ---------------------------------------------------------------------------
# Levenshtein 거리 계산
# ---------------------------------------------------------------------------

def levenshtein_distance(s1: str, s2: str) -> int:
    """
    두 문자열 간의 Levenshtein(편집) 거리를 반환한다.
    공간 효율을 위해 행 2개짜리 DP를 사용한다.
    """
    if s1 == s2:
        return 0
    len1, len2 = len(s1), len(s2)
    if len1 == 0:
        return len2
    if len2 == 0:
        return len1

    # 짧은 쪽을 s2로 고정해 메모리 절약
    if len1 < len2:
        s1, s2 = s2, s1
        len1, len2 = len2, len1

    prev = list(range(len2 + 1))
    curr = [0] * (len2 + 1)

    for i in range(1, len1 + 1):
        curr[0] = i
        for j in range(1, len2 + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            curr[j] = min(
                curr[j - 1] + 1,        # 삽입
                prev[j] + 1,            # 삭제
                prev[j - 1] + cost,     # 치환
            )
        prev, curr = curr, prev

    return prev[len2]


def similarity_score(s1: str, s2: str) -> float:
    """
    편집 거리를 0~1 유사도 점수로 변환한다.
    1.0이면 완전 동일, 0.0이면 완전히 다름.
    """
    if not s1 and not s2:
        return 1.0
    max_len = max(len(s1), len(s2))
    if max_len == 0:
        return 1.0
    dist = levenshtein_distance(s1, s2)
    return 1.0 - dist / max_len


# ---------------------------------------------------------------------------
# 도메인 정규화 (비교 전 전처리)
# ---------------------------------------------------------------------------

def normalize_for_comparison(domain_part: str) -> str:
    """
    도메인의 SLD(Second Level Domain) 부분을 비교용으로 정규화한다.

    적용 순서:
      1. 소문자 변환
      2. 유니코드 NFKC 정규화 (IDN 처리)
      3. leet speak 역정규화 (normalize_brand_token 활용)
      4. 시각적 혼동 문자쌍 치환 (rn→m 등)
      5. 하이픈/점 제거
    """
    text = (domain_part or "").lower().strip()

    # 유니코드 정규화 (é → e 등)
    text = unicodedata.normalize("NFKC", text)

    # leet speak 정규화 (0→o, 1→l, 3→e 등) — preprocessing_pipeline_new 함수 활용
    text = normalize_brand_token(text)

    # 시각적 혼동 문자쌍 치환
    for confusable, replacement in CONFUSABLE_PAIRS:
        text = text.replace(confusable, replacement)

    # 구분자 제거
    text = text.replace("-", "").replace(".", "")

    return text


def extract_sld(registrable_domain: str) -> str:
    """
    registrable domain(example.com)에서 SLD(example)만 추출한다.
    """
    if not registrable_domain:
        return ""
    parts = registrable_domain.split(".")
    return parts[0] if parts else ""


# ---------------------------------------------------------------------------
# 브랜드 루트 도메인 캐싱
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _get_brand_sld_map() -> Dict[str, List[Tuple[str, str]]]:
    """
    브랜드별 공식 SLD 목록을 반환한다.
    반환값: {brand_name: [(sld, root_domain), ...]}

    예: {"paypal": [("paypal", "paypal.com")], ...}
    """
    result: Dict[str, List[Tuple[str, str]]] = {}
    for brand, roots in BRAND_ROOT_DOMAINS.items():
        slds = []
        for root in roots:
            sld = extract_sld(root)
            if sld:
                slds.append((sld, root))
        if slds:
            result[brand] = slds
    return result


def load_top_domains(whitelist_csv: Path) -> List[str]:
    """
    whitelist.csv에서 정상 도메인 목록을 로드한다.
    make_lists.py가 생성한 data/whitelist.csv를 그대로 활용.
    """
    if not whitelist_csv.exists():
        return []
    df = pd.read_csv(whitelist_csv)
    if "domain" not in df.columns:
        return []
    return df["domain"].dropna().str.lower().str.strip().tolist()


# ---------------------------------------------------------------------------
# 핵심 탐지 함수
# ---------------------------------------------------------------------------

def _is_exact_brand_root(root_domain: str) -> Optional[str]:
    """
    해당 root domain이 공식 브랜드 루트이면 브랜드 이름을 반환, 아니면 None.
    """
    if root_domain in _ALL_BRAND_ROOTS:
        # 어느 브랜드 소속인지 찾기
        for brand, roots in BRAND_ROOT_DOMAINS.items():
            if root_domain in roots:
                return brand
    return None


def _find_brand_impersonation(
    sld: str,
    normalized_sld: str,
    threshold: float,
) -> List[Dict]:
    """
    SLD를 모든 브랜드 공식 SLD와 비교해 유사도가 임계값 이상인 항목을 반환한다.

    반환값: [{"brand": str, "official_root": str, "similarity": float, "edit_distance": int}, ...]
    """
    brand_sld_map = _get_brand_sld_map()
    matches = []

    for brand, sld_pairs in brand_sld_map.items():
        for official_sld, official_root in sld_pairs:
            normalized_official = normalize_for_comparison(official_sld)

            # 원본 SLD까지 같으면 공식 도메인이므로 스킵
            # 정규화 후 같더라도 원본이 다르면 lookalike (paypa1 vs paypal)
            if sld == official_sld:
                continue

            dist = levenshtein_distance(normalized_sld, normalized_official)

            # 정규화 전 원본끼리도 비교해서 더 좋은 유사도 채택
            raw_dist = levenshtein_distance(sld, official_sld)
            raw_score = similarity_score(sld, official_sld)

            if dist == 0:
                score = 1.0
                orig_dist = raw_dist
            else:
                if dist > MAX_EDIT_DISTANCE and raw_dist > MAX_EDIT_DISTANCE:
                    continue
                norm_score = similarity_score(normalized_sld, normalized_official)
                # 정규화 전/후 중 더 높은 유사도 채택
                score = max(norm_score, raw_score)
                orig_dist = min(dist, raw_dist)
                effective_threshold = threshold - 0.10 if orig_dist == 1 else threshold
                if score < effective_threshold:
                    continue

            matches.append({
                "brand": brand,
                "official_root": official_root,
                "matched_sld": official_sld,
                "similarity": round(score, 4),
                "edit_distance": orig_dist,
            })

    # 유사도 내림차순 정렬
    matches.sort(key=lambda x: (-x["similarity"], x["edit_distance"]))
    return matches


def _check_brand_token_in_sld(sld: str, root_domain: str) -> Optional[Dict]:
    """
    SLD 안에 브랜드 토큰이 포함되어 있으나 공식 루트가 아닌 패턴을 탐지한다.
    예: microsoft-login.top → SLD='microsoft-login', 'microsoft' 포함, 공식 루트 아님

    Levenshtein으로 잡기 어려운 '브랜드명+키워드' 조합 탐지용.
    """
    if root_domain in _ALL_BRAND_ROOTS:
        return None

    sld_tokens = tokenize_text(sld)
    for token in sld_tokens:
        normalized = normalize_brand_token(token)
        for brand, aliases in BRAND_ALIASES.items():
            if normalized in aliases:
                official_roots = BRAND_ROOT_DOMAINS.get(brand, frozenset())
                if root_domain not in official_roots:
                    return {
                        "brand": brand,
                        "matched_token": token,
                        "pattern": "brand_token_in_sld",
                    }
    return None


def _check_subdomain_brand_hiding(host: str) -> Optional[Dict]:
    """
    서브도메인에 브랜드명을 숨긴 패턴을 탐지한다.
    예: paypal.evil.com → paypal이 서브도메인, 실제 루트는 evil.com

    공식 브랜드 루트가 아닌 도메인의 서브도메인에 브랜드 토큰이 있으면 위험 신호.
    """
    root_domain = extract_registrable_domain(host)

    # 공식 브랜드 루트면 정상
    if root_domain in _ALL_BRAND_ROOTS:
        return None

    # 서브도메인 부분 추출
    if root_domain and host.endswith(f".{root_domain}"):
        subdomain_part = host[: -(len(root_domain) + 1)]
    else:
        subdomain_part = ""

    if not subdomain_part:
        return None

    # 서브도메인 토큰에서 브랜드 매칭
    tokens = tokenize_text(subdomain_part)
    for token in tokens:
        normalized = normalize_brand_token(token)
        for brand, aliases in BRAND_ALIASES.items():
            if normalized in aliases:
                return {
                    "brand": brand,
                    "subdomain_brand_token": token,
                    "actual_root": root_domain,
                    "pattern": "brand_in_subdomain",
                }

    return None


# ---------------------------------------------------------------------------
# 공개 인터페이스
# ---------------------------------------------------------------------------

def check_domain_similarity(
    url: str,
    threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    whitelist_csv: Path = Path("data/whitelist.csv"),
) -> Dict:
    """
    URL을 받아 유사 도메인 탐지 결과를 반환한다.

    Args:
        url: 검사할 URL
        threshold: 유사도 임계값 (0~1, 기본값 0.80)
        whitelist_csv: 정상 도메인 목록 CSV (data/whitelist.csv)

    Returns:
        {
            "url": str,
            "host": str,
            "root_domain": str,
            "is_official_brand_domain": bool,
            "official_brand": str | None,       # 공식 브랜드 루트인 경우
            "lookalike_matches": [...],          # Levenshtein 유사 브랜드 목록
            "subdomain_hiding": dict | None,     # 서브도메인 브랜드 은닉 탐지
            "is_lookalike": bool,                # 최종 유사 도메인 여부
            "risk_reason": str,                  # 탐지 이유 요약
            "top_similarity": float,             # 가장 높은 유사도
            "top_brand": str,                    # 가장 유사한 브랜드
        }
    """
    parsed = urlparse(url)
    host = canonicalize_host(parsed.hostname or "")
    root_domain = extract_registrable_domain(host)
    sld = extract_sld(root_domain)
    normalized_sld = normalize_for_comparison(sld)

    result: Dict = {
        "url": url,
        "host": host,
        "root_domain": root_domain,
        "is_official_brand_domain": False,
        "official_brand": None,
        "lookalike_matches": [],
        "subdomain_hiding": None,
        "is_lookalike": False,
        "risk_reason": "",
        "top_similarity": 0.0,
        "top_brand": "",
    }

    if not host or not root_domain:
        result["risk_reason"] = "no_host"
        return result

    # 1. 공식 브랜드 루트 여부 확인
    official_brand = _is_exact_brand_root(root_domain)
    if official_brand:
        result["is_official_brand_domain"] = True
        result["official_brand"] = official_brand
        result["risk_reason"] = "official_brand_domain"
        return result

    # 2. Levenshtein 유사도 비교
    if normalized_sld and len(normalized_sld) >= 3:
        matches = _find_brand_impersonation(sld, normalized_sld, threshold)
        result["lookalike_matches"] = matches

        if matches:
            top = matches[0]
            result["is_lookalike"] = True
            result["top_similarity"] = top["similarity"]
            result["top_brand"] = top["brand"]
            result["risk_reason"] = (
                f"lookalike:{top['brand']}:"
                f"sim={top['similarity']:.2f}:dist={top['edit_distance']}"
            )

    # 3. SLD 내 브랜드 토큰 포함 탐지 (microsoft-login.top 류)
    brand_token_hit = _check_brand_token_in_sld(sld, root_domain)
    if brand_token_hit and not result["is_lookalike"]:
        result["is_lookalike"] = True
        result["top_brand"] = brand_token_hit["brand"]
        result["top_similarity"] = 0.95  # 토큰 완전 일치이므로 높은 점수 부여
        result["risk_reason"] = (
            f"brand_token_in_sld:{brand_token_hit['brand']}:"
            f"token={brand_token_hit['matched_token']}"
        )

    # 4. 서브도메인 브랜드 은닉 탐지
    subdomain_hit = _check_subdomain_brand_hiding(host)
    if subdomain_hit:
        result["subdomain_hiding"] = subdomain_hit
        result["is_lookalike"] = True
        if not result["risk_reason"]:
            result["risk_reason"] = (
                f"subdomain_hiding:{subdomain_hit['brand']}@{subdomain_hit['actual_root']}"
            )
        else:
            result["risk_reason"] += (
                f"|subdomain_hiding:{subdomain_hit['brand']}@{subdomain_hit['actual_root']}"
            )

    if not result["risk_reason"]:
        result["risk_reason"] = "no_lookalike_detected"

    return result


def batch_check(
    urls: List[str],
    threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    whitelist_csv: Path = Path("data/whitelist.csv"),
) -> pd.DataFrame:
    """
    여러 URL을 일괄 검사해 DataFrame으로 반환한다.
    """
    rows = []
    for url in urls:
        r = check_domain_similarity(url, threshold=threshold, whitelist_csv=whitelist_csv)
        rows.append({
            "url": r["url"],
            "host": r["host"],
            "root_domain": r["root_domain"],
            "is_official_brand_domain": r["is_official_brand_domain"],
            "official_brand": r["official_brand"] or "",
            "is_lookalike": r["is_lookalike"],
            "top_brand": r["top_brand"],
            "top_similarity": r["top_similarity"],
            "risk_reason": r["risk_reason"],
            "lookalike_count": len(r["lookalike_matches"]),
            "has_subdomain_hiding": r["subdomain_hiding"] is not None,
        })
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 단독 실행 진입점
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Levenshtein 기반 유사 도메인(룩얼라이크) 탐지"
    )
    parser.add_argument(
        "--url",
        type=str,
        nargs="+",
        help="검사할 URL (복수 가능)",
    )
    parser.add_argument(
        "--url-file",
        type=Path,
        default=None,
        help="URL 목록 텍스트 파일 (1줄 1URL)",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_SIMILARITY_THRESHOLD,
        help=f"유사도 임계값 0~1 (기본값: {DEFAULT_SIMILARITY_THRESHOLD})",
    )
    parser.add_argument(
        "--whitelist",
        type=Path,
        default=Path("data/whitelist.csv"),
        help="정상 도메인 목록 CSV",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default=None,
        help="결과를 저장할 CSV 파일 경로 (선택)",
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
        raise ValueError("--url 또는 --url-file 중 하나는 필요합니다.")

    df = batch_check(urls, threshold=args.threshold, whitelist_csv=args.whitelist)

    pd.set_option("display.max_colwidth", 80)
    pd.set_option("display.width", 160)
    print(df.to_string(index=False))

    if args.output_csv:
        args.output_csv.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(args.output_csv, index=False, encoding="utf-8-sig")
        print(f"\n결과 저장: {args.output_csv}")


if __name__ == "__main__":
    main()