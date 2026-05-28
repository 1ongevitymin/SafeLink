from urllib.parse import urlparse
from datetime import datetime, date, timedelta
import json

import whois
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.whois_cache import WhoisCache


def extract_domain(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname.lower() if parsed.hostname else ""


def _normalize_whois_date(value):
    if isinstance(value, list):
        value = value[0] if value else None

    if isinstance(value, datetime):
        return value.date()

    if isinstance(value, date):
        return value

    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value).date()
        except ValueError:
            return None

    return None


def parse_cached_raw_data(raw_data: str) -> dict:
    try:
        return json.loads(raw_data)
    except Exception:
        return {}


def get_cached_whois(db: Session, domain: str):
    return db.query(WhoisCache).filter(WhoisCache.domain == domain).first()


def save_whois_cache(
    db: Session,
    domain: str,
    raw_data: str,
    ttl_hours: int | None = None,
):
    now = datetime.utcnow()
    ttl = ttl_hours if ttl_hours is not None else getattr(settings, "WHOIS_CACHE_TTL_HOURS", 24)
    expires_at = now + timedelta(hours=ttl)

    cached = db.query(WhoisCache).filter(WhoisCache.domain == domain).first()

    if cached:
        cached.raw_data = raw_data
        cached.fetched_at = now
        cached.expires_at = expires_at
    else:
        cached = WhoisCache(
            domain=domain,
            raw_data=raw_data,
            fetched_at=now,
            expires_at=expires_at,
        )
        db.add(cached)

    db.commit()
    db.refresh(cached)
    return cached


def get_whois_info(db: Session, url: str) -> dict:
    domain = extract_domain(url)

    cached = get_cached_whois(db, domain)
    if cached and cached.expires_at > datetime.utcnow():
        cached_data = parse_cached_raw_data(cached.raw_data)
        creation_date = _normalize_whois_date(cached_data.get("creation_date"))
        whois_available = cached_data.get("whois_available", True)

        domain_age_days = None
        is_new_domain = None

        if creation_date:
            domain_age_days = (date.today() - creation_date).days
            is_new_domain = domain_age_days < 30

        return {
            "domain": domain,
            "cache_hit": True,
            "domain_age_days": domain_age_days,
            "is_new_domain": is_new_domain,
            "whois_available": whois_available,
        }

    try:
        result = whois.whois(domain)
        creation_date = _normalize_whois_date(result.creation_date)

        raw_data = json.dumps(
            {
                "creation_date": creation_date.isoformat() if creation_date else None,
                "whois_available": True,
            }
        )
        save_whois_cache(db, domain, raw_data)

        domain_age_days = None
        is_new_domain = None

        if creation_date:
            domain_age_days = (date.today() - creation_date).days
            is_new_domain = domain_age_days < 30

        return {
            "domain": domain,
            "cache_hit": False,
            "domain_age_days": domain_age_days,
            "is_new_domain": is_new_domain,
            "whois_available": True,
        }

    except Exception as e:
        print(f"[WHOIS ERROR] domain={domain}, error={e}")

        raw_data = json.dumps(
            {
                "creation_date": None,
                "whois_available": False,
            }
        )
        save_whois_cache(db, domain, raw_data, ttl_hours=1)

        return {
            "domain": domain,
            "cache_hit": False,
            "domain_age_days": None,
            "is_new_domain": None,
            "whois_available": False,
        }