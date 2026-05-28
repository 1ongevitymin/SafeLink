import socket
import time
from urllib.parse import urlparse, urljoin

import requests


SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "tiny.cc",
    "short.link",
    "buly.kr",
}


def is_private_ip(ip: str) -> bool:
    return (
        ip.startswith("10.")
        or ip.startswith("127.")
        or ip.startswith("192.168.")
        or ip.startswith("172.")
    )


def is_shortener_domain(domain: str) -> bool:
    domain = domain.lower().replace("www.", "")
    return any(
        domain == shortener or domain.endswith("." + shortener)
        for shortener in SHORTENER_DOMAINS
    )


def resolve_url(url: str) -> dict:
    start = time.perf_counter()

    domain = urlparse(url).netloc.lower().replace("www.", "")

    result = {
        "final_url": url,
        "is_redirected": False,
        "redirect_count": 0,
        "redirect_chain": [],
        "resolver_duration_ms": 0,
        "is_shortened": is_shortener_domain(domain),
        "resolve_failed": False,
        "resolver_status_code": None,
        "resolver_error": None,
    }

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/136.0.0.0 Safari/537.36"
        ),
        "Accept": (
            "text/html,application/xhtml+xml,"
            "application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8",
        "Referer": "https://google.com",
        "Connection": "close",
    }

    try:
        response = requests.get(
            url,
            allow_redirects=False,
            timeout=7,
            headers=headers,
        )

        result["resolver_status_code"] = response.status_code

        location = response.headers.get("Location")

        if response.status_code in (301, 302, 303, 307, 308) and location:
            final_url = urljoin(url, location)

            result["final_url"] = final_url
            result["is_redirected"] = True
            result["redirect_count"] = 1
            result["redirect_chain"] = [url]
            result["resolve_failed"] = False
            return result

        if result["is_shortened"]:
            result["resolve_failed"] = True
            result["resolver_error"] = (
                "Shortened URL returned no Location header."
            )

    except Exception as e:
        result["resolve_failed"] = True
        result["resolver_error"] = str(e)

    finally:
        result["resolver_duration_ms"] = int(
            (time.perf_counter() - start) * 1000
        )

    return result