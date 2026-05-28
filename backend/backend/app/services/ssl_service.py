from urllib.parse import urlparse
from datetime import datetime, timedelta
import json
import socket
import ssl

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.ssl_cache import SslCache


def extract_domain(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname.lower() if parsed.hostname else ""


def parse_cached_raw_data(raw_data: str) -> dict:
    try:
        return json.loads(raw_data)
    except Exception:
        return {}


def get_cached_ssl(db: Session, domain: str):
    return db.query(SslCache).filter(SslCache.domain == domain).first()


def save_ssl_cache(
    db: Session,
    domain: str,
    raw_data: str,
    ttl_hours: int | None = None,
):
    now = datetime.utcnow()
    ttl = ttl_hours if ttl_hours is not None else getattr(settings, "SSL_CACHE_TTL_HOURS", 24)
    expires_at = now + timedelta(hours=ttl)

    cached = db.query(SslCache).filter(SslCache.domain == domain).first()

    if cached:
        cached.raw_data = raw_data
        cached.fetched_at = now
        cached.expires_at = expires_at
    else:
        cached = SslCache(
            domain=domain,
            raw_data=raw_data,
            fetched_at=now,
            expires_at=expires_at,
        )
        db.add(cached)

    db.commit()
    db.refresh(cached)
    return cached


def _parse_ssl_date(value: str):
    if not value:
        return None

    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
    except Exception:
        return None


def _extract_common_name(name_tuple) -> str | None:
    try:
        for item in name_tuple:
            for key, value in item:
                if key == "commonName":
                    return value
    except Exception:
        return None

    return None


def _fetch_ssl_certificate(domain: str) -> dict:
    context = ssl.create_default_context()

    with socket.create_connection((domain, 443), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()

    issuer = _extract_common_name(cert.get("issuer"))
    subject = _extract_common_name(cert.get("subject"))

    not_before = _parse_ssl_date(cert.get("notBefore"))
    not_after = _parse_ssl_date(cert.get("notAfter"))

    valid_days = None
    days_until_expiry = None
    is_expired = None

    if not_before and not_after:
        valid_days = (not_after - not_before).days

    if not_after:
        days_until_expiry = (not_after - datetime.utcnow()).days
        is_expired = not_after < datetime.utcnow()

    return {
        "ssl_available": True,
        "ssl_issuer": issuer,
        "ssl_subject": subject,
        "ssl_valid_days": valid_days,
        "ssl_days_until_expiry": days_until_expiry,
        "ssl_is_expired": is_expired,
        "ssl_is_lets_encrypt": bool(issuer and "let's encrypt" in issuer.lower()),
    }


def get_ssl_info(db: Session, url: str) -> dict:
    domain = extract_domain(url)

    if not domain:
        return {
            "domain": "",
            "cache_hit": False,
            "ssl_available": False,
            "ssl_issuer": None,
            "ssl_subject": None,
            "ssl_valid_days": None,
            "ssl_days_until_expiry": None,
            "ssl_is_expired": None,
            "ssl_is_lets_encrypt": None,
        }

    cached = get_cached_ssl(db, domain)
    if cached and cached.expires_at > datetime.utcnow():
        cached_data = parse_cached_raw_data(cached.raw_data)

        return {
            "domain": domain,
            "cache_hit": True,
            "ssl_available": cached_data.get("ssl_available", False),
            "ssl_issuer": cached_data.get("ssl_issuer"),
            "ssl_subject": cached_data.get("ssl_subject"),
            "ssl_valid_days": cached_data.get("ssl_valid_days"),
            "ssl_days_until_expiry": cached_data.get("ssl_days_until_expiry"),
            "ssl_is_expired": cached_data.get("ssl_is_expired"),
            "ssl_is_lets_encrypt": cached_data.get("ssl_is_lets_encrypt"),
        }

    try:
        result = _fetch_ssl_certificate(domain)

        raw_data = json.dumps(result)
        save_ssl_cache(db, domain, raw_data)

        return {
            "domain": domain,
            "cache_hit": False,
            **result,
        }

    except Exception as e:
        print(f"[SSL ERROR] domain={domain}, error={e}")

        result = {
            "ssl_available": False,
            "ssl_issuer": None,
            "ssl_subject": None,
            "ssl_valid_days": None,
            "ssl_days_until_expiry": None,
            "ssl_is_expired": None,
            "ssl_is_lets_encrypt": None,
        }

        raw_data = json.dumps(result)
        save_ssl_cache(db, domain, raw_data, ttl_hours=1)

        return {
            "domain": domain,
            "cache_hit": False,
            **result,
        }