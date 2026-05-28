import pandas as pd
from urllib.parse import urlparse
import tldextract

# ---------------------------
# 1. 화이트리스트 생성
# ---------------------------
tranco = pd.read_csv(
    'data/sources/normal/tranco_top_1m.csv',
    header=None,
    names=['rank', 'domain'],
    nrows=100000
)[['domain']]

umbrella = pd.read_csv(
    'data/sources/normal/umbrella_top_1m.csv',
    header=None,
    names=['rank', 'domain'],
    nrows=100000
)[['domain']]

majestic = pd.read_csv(
    'data/sources/normal/majestic_million.csv',
    usecols=['Domain'],
    nrows=100000
).rename(columns={'Domain': 'domain'})

whitelist = pd.concat([tranco, umbrella, majestic]).drop_duplicates(subset=['domain'])
whitelist['reason'] = 'top_list'
whitelist.to_csv('data/whitelist.csv', index=False)

print('whitelist:', len(whitelist))


# ---------------------------
# 2. 블랙리스트 생성
# ---------------------------
ext = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=None)

pt = pd.read_csv('data/sources/phishing/phishtank.csv', usecols=['url', 'target'])
pt = pt[pt['target'] != 'Other'][['url']]

op = pd.read_csv(
    'data/sources/phishing/openphish_feed.txt',
    header=None,
    names=['url']
)

ph = pd.read_csv('data/sources/phishing/phiusiil_phishing.csv', usecols=['url'])


def to_domain(url):
    try:
        h = urlparse(str(url)).hostname or ''
        r = ext(h)
        if r.domain and r.suffix:
            return f"{r.domain}.{r.suffix}"
        return ''
    except:
        return ''


bl = pd.concat([pt, op, ph])
bl['domain'] = bl['url'].map(to_domain)
bl = bl[bl['domain'] != ''][['domain']].drop_duplicates()

# 화이트리스트에 있는 도메인은 블랙리스트에서 제거
whitelist_domains = set(whitelist['domain'])
bl = bl[~bl['domain'].isin(whitelist_domains)]

bl['reason'] = 'known_phishing'
bl.to_csv('data/blacklist.csv', index=False)

print('blacklist:', len(bl))