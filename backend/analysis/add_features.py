#!/usr/bin/env python3
"""
STEP 2: Add 6 new features and rebuild train/test split with stratified 8:2 ratio.

New features:
  - domain_randomness       : Randomness score of SLD (0~1, higher = more random)
  - tld_in_subdomain        : TLD string found in subdomain tokens (binary)
  - has_non_standard_port   : Non-standard port used (binary)
  - path_extension_risk     : File extension risk level (0=none/safe, 1=medium, 2=high)
  [Korea experiment]
  - is_kr_tld               : Korean TLD (.kr/.ac.kr/.go.kr/.or.kr etc.) (binary)
  - is_known_korean_domain  : Matches major Korean domain whitelist (binary)

Split strategy: stratified random 80/20
  - Same phishing/legit ratio preserved in both train and test
  - Randomly shuffled before split
Output (Korea experiment): train_korea.csv, test_korea.csv, processed_dataset_korea.csv
"""

import re, sys, math
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split

BASE         = Path(__file__).parent.parent
ANALYSIS_DIR = Path(__file__).parent

# ── Constants ────────────────────────────────────────────────
STANDARD_PORTS = {80, 443, 8080, 8443}
COMMON_TLDS = {
    "com","net","org","edu","gov","mil","int","co","io","me","info",
    "biz","kr","uk","de","fr","jp","cn","ru","br","in","au","ca",
    "top","xyz","site","online","store","app","dev","web","ac","go"
}
EXT_HIGH = {".exe",".bat",".cmd",".scr",".vbs",".js",".msi",".dll",".ps1",".sh",".zip",".rar"}
EXT_MED  = {".php",".asp",".aspx",".cgi",".pl",".py"}

# ── Korean domain whitelist ───────────────────────────────────
# Root domains of major Korean services/companies.
# is_known_korean_domain matches root domain, so map.naver.com → naver.com ✓
KNOWN_KOREAN_DOMAINS = {
    # 포털 / 검색
    "naver.com", "kakao.com", "daum.net", "nate.com",
    # 대기업
    "samsung.com", "lg.com", "sk.com", "kt.com", "lge.com", "hyundai.com",
    "lotte.com", "hynix.com", "posco.com",
    # 금융
    "toss.im", "kakaobank.com", "kbstar.com", "shinhan.com",
    "wooribank.com", "ibk.co.kr", "hanabank.com", "nonghyup.com",
    # 쇼핑 / 배달
    "coupang.com", "baemin.com", "coupangeats.com", "yogiyo.co.kr",
    "gmarket.co.kr", "auction.co.kr", "11st.co.kr",
    "oliveyoung.co.kr", "musinsa.com", "daangn.com", "bunjang.co.kr",
    # 미디어 / 스트리밍
    "watcha.com", "wavve.com", "tving.com", "melon.com", "bugs.co.kr",
    # 커뮤니티 / 정보
    "dcinside.com", "namu.wiki", "everytime.kr", "tistory.com",
    # 취업
    "saramin.co.kr", "alba.co.kr", "albamon.com", "jobkorea.co.kr", "incruit.com",
    # 지도 / 교통
    "kakaomobility.com", "tmoney.co.kr",
    # 기타 한국 서비스
    "siksinhot.com", "wadiz.kr", "wanted.co.kr",
}

COMMON_BIGRAMS = {
    "th","he","in","er","an","re","on","en","at","es","ed","is","it","al","ar",
    "st","to","nt","ng","se","ha","as","ou","io","le","ve","co","me","de","hi",
    "ri","ro","ic","ne","ea","ra","ce","li","ch","ll","be","ma","si","om","ur",
    "ca","el","ta","la","ns","di","ti","no","us","et","or","te","nd","ge","ly",
    "ss","ow","tr","un","of","ry","lo","ac","il","fi","ld","so","ir","wi","wh",
    "ee","wa","pl","po","pr","sp","sc","sh","sk","sl","sm","sn","sw","wr"
}


def domain_randomness(sld: str) -> float:
    if not sld or len(sld) < 3:
        return 0.0
    s = sld.lower()
    from collections import Counter
    freq = Counter(s)
    total = len(s)
    entropy = -sum((c/total)*math.log2(c/total) for c in freq.values())
    max_ent = math.log2(min(total, 26))
    entropy_score = entropy / max_ent if max_ent > 0 else 0.0

    bigrams = [s[i:i+2] for i in range(len(s)-1)]
    if bigrams:
        known = sum(1 for bg in bigrams if bg in COMMON_BIGRAMS)
        bigram_score = 1.0 - (known / len(bigrams))
    else:
        bigram_score = 0.5

    vowels = set("aeiou")
    max_cons, run = 0, 0
    for ch in s:
        if ch.isalpha() and ch not in vowels:
            run += 1; max_cons = max(max_cons, run)
        else:
            run = 0
    cons_score = min(max_cons / 6.0, 1.0)

    return round(float(np.clip(entropy_score*0.4 + bigram_score*0.4 + cons_score*0.2, 0, 1)), 4)


def tld_in_subdomain(subdomain: str) -> int:
    if not subdomain:
        return 0
    tokens = re.split(r"[.\-_]", subdomain.lower())
    return int(any(tok in COMMON_TLDS for tok in tokens if tok))


def has_non_standard_port(url: str) -> int:
    from urllib.parse import urlparse
    try:
        port = urlparse(url).port
        return 0 if port is None else int(port not in STANDARD_PORTS)
    except Exception:
        return 0


def path_extension_risk(path: str) -> int:
    if not path or path == "/":
        return 0
    last = path.rstrip("/").split("/")[-1]
    dot_idx = last.rfind(".")
    if dot_idx == -1:
        return 0
    ext = last[dot_idx:].lower()
    if ext in EXT_HIGH: return 2
    if ext in EXT_MED:  return 1
    return 0


def is_kr_tld(url: str) -> int:
    """Returns 1 if URL uses a Korean TLD (.kr / .ac.kr / .go.kr / .or.kr / .co.kr etc.)"""
    try:
        from urllib.parse import urlparse
        host = urlparse(url).hostname or ""
        labels = host.lower().rstrip(".").split(".")
        # suffix가 'kr'이면 한국 TLD (.kr, .ac.kr, .go.kr, .co.kr 모두 포함)
        return int(len(labels) >= 2 and labels[-1] == "kr")
    except Exception:
        return 0


def is_known_korean_domain(url: str, extractor=None) -> int:
    """Returns 1 if URL's root domain matches major Korean domain whitelist."""
    try:
        if extractor is None:
            import tldextract as _tldx
            extractor = _tldx.TLDExtract(suffix_list_urls=None, cache_dir=None)
        ext  = extractor(str(url))
        root = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else ""
        return int(root in KNOWN_KOREAN_DOMAINS)
    except Exception:
        return 0


def add_new_features(df: pd.DataFrame) -> pd.DataFrame:
    import tldextract
    from urllib.parse import urlparse
    extractor = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=None)

    def _extract(url):
        try:
            ext    = extractor(str(url))
            parsed = urlparse(str(url))
            return {
                "domain_randomness":      domain_randomness(ext.domain or ""),
                "tld_in_subdomain":       tld_in_subdomain(ext.subdomain or ""),
                "has_non_standard_port":  has_non_standard_port(str(url)),
                "path_extension_risk":    path_extension_risk(parsed.path or ""),
                "is_kr_tld":              is_kr_tld(str(url)),
                "is_known_korean_domain": is_known_korean_domain(str(url), extractor),
            }
        except Exception:
            return {"domain_randomness":0.0,"tld_in_subdomain":0,
                    "has_non_standard_port":0,"path_extension_risk":0,
                    "is_kr_tld":0,"is_known_korean_domain":0}

    url_col = "url" if "url" in df.columns else df.columns[0]
    print(f"  URL column: '{url_col}', rows: {len(df):,}")
    feats = df[url_col].apply(_extract).apply(pd.Series)
    return pd.concat([df.reset_index(drop=True), feats.reset_index(drop=True)], axis=1)


if __name__ == "__main__":
    print("=" * 60)
    print("STEP 2: Add 6 new features + Stratified 8:2 split (Korea experiment)")
    print("=" * 60)

    # ── Load processed dataset ────────────────────────────────
    proc_path = BASE / "data/processed_dataset_new.csv"
    print(f"\n[1/5] Loading: {proc_path.name}")
    proc_df = pd.read_csv(proc_path, low_memory=False)
    print(f"  Rows: {len(proc_df):,} | Columns: {len(proc_df.columns)}")
    vc = proc_df["target"].value_counts()
    print(f"  Class dist  -> legit: {vc.get(0,0):,}  phishing: {vc.get(1,0):,}")

    # ── Add new features ──────────────────────────────────────
    print("\n[2/5] Extracting new features...")
    proc_df_v2 = add_new_features(proc_df)

    # Per-class stats for new features
    new_feats = ["domain_randomness","tld_in_subdomain","has_non_standard_port","path_extension_risk",
                 "is_kr_tld","is_known_korean_domain"]
    print("\n  New feature stats (mean by target):")
    print(f"  {'Feature':<35} {'Legit':>8}  {'Phish':>8}")
    print(f"  {'-'*55}")
    for f in new_feats:
        means = proc_df_v2.groupby("target")[f].mean()
        print(f"  {f:<35} {means.get(0,0):>8.4f}  {means.get(1,0):>8.4f}")

    # ── Stratified 8:2 split ──────────────────────────────────
    print("\n[3/5] Stratified 8:2 split (shuffle=True)...")

    # Separate by class first to ensure correct ratio
    legit_df  = proc_df_v2[proc_df_v2["target"] == 0].copy()
    phish_df  = proc_df_v2[proc_df_v2["target"] == 1].copy()

    print(f"  Before split -> legit: {len(legit_df):,}  phish: {len(phish_df):,}")

    # Stratified split (preserves class ratio in both sets)
    train_legit, test_legit = train_test_split(
        legit_df, test_size=0.2, random_state=42, shuffle=True
    )
    train_phish, test_phish = train_test_split(
        phish_df, test_size=0.2, random_state=42, shuffle=True
    )

    train_v2 = pd.concat([train_legit, train_phish]).sample(frac=1, random_state=42).reset_index(drop=True)
    test_v2  = pd.concat([test_legit,  test_phish ]).sample(frac=1, random_state=42).reset_index(drop=True)

    train_vc = train_v2["target"].value_counts()
    test_vc  = test_v2["target"].value_counts()

    print(f"  Train -> legit: {train_vc.get(0,0):,}  phish: {train_vc.get(1,0):,}  "
          f"  ratio: 1:{train_vc.get(1,0)/max(train_vc.get(0,0),1):.3f}")
    print(f"  Test  -> legit: {test_vc.get(0,0):,}  phish: {test_vc.get(1,0):,}  "
          f"  ratio: 1:{test_vc.get(1,0)/max(test_vc.get(0,0),1):.3f}")
    print(f"  Total: {len(train_v2):,} train / {len(test_v2):,} test  "
          f"({len(train_v2)/(len(train_v2)+len(test_v2))*100:.1f}% / "
          f"{len(test_v2)/(len(train_v2)+len(test_v2))*100:.1f}%)")

    # ── Save ──────────────────────────────────────────────────
    print("\n[4/5] Saving files (Korea experiment)...")
    proc_df_v2.to_csv(BASE/"data/processed_dataset_korea.csv", index=False)
    train_v2.to_csv(BASE/"data/train_korea.csv", index=False)
    test_v2.to_csv(BASE/"data/test_korea.csv",   index=False)
    print(f"  data/processed_dataset_korea.csv ({len(proc_df_v2):,} rows)")
    print(f"  data/train_korea.csv ({len(train_v2):,} rows)")
    print(f"  data/test_korea.csv  ({len(test_v2):,} rows)")

    # ── Correlation check for new features ───────────────────
    print("\n[5/5] New feature correlation check:")
    corr = proc_df_v2[new_feats].corr()
    print(corr.round(3).to_string())
    print("\nDone!")
