from urllib.parse import urlparse, urlunparse


def normalize_url(raw_url: str) -> str:
    raw_url = raw_url.strip()

    if not raw_url:
        raise ValueError("URL is empty.")

    parsed = urlparse(raw_url)

    if not parsed.scheme or not parsed.netloc:
        raise ValueError("Invalid URL format.")

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path if parsed.path else "/"

    # query, fragment 제거
    normalized = urlunparse((scheme, netloc, path, "", "", ""))

    # path가 "/"가 아닌 경우 마지막 "/" 제거
    if normalized.endswith("/") and path != "/":
        normalized = normalized[:-1]

    return normalized