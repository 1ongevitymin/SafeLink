from urllib.parse import urlparse
from datetime import datetime, timedelta
import json
import ipaddress

import dns.resolver
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.dns_cache import DnsCache


def extract_domain(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname.lower() if parsed.hostname else ""


def parse_cached_raw_data(raw_data: str) -> dict:
    try:
        return json.loads(raw_data)
    except Exception:
        return {}


def get_cached_dns(db: Session, domain: str):
    return db.query(DnsCache).filter(DnsCache.domain == domain).first()


def save_dns_cache(
    db: Session,
    domain: str,
    raw_data: str,
    ttl_hours: int | None = None,
):
    now = datetime.utcnow()
    ttl = ttl_hours if ttl_hours is not None else getattr(settings, "DNS_CACHE_TTL_HOURS", 24)
    expires_at = now + timedelta(hours=ttl)

    cached = db.query(DnsCache).filter(DnsCache.domain == domain).first()

    if cached:
        cached.raw_data = raw_data
        cached.fetched_at = now
        cached.expires_at = expires_at
    else:
        cached = DnsCache(
            domain=domain,
            raw_data=raw_data,
            fetched_at=now,
            expires_at=expires_at,
        )
        db.add(cached)

    db.commit()
    db.refresh(cached)
    return cached


def resolve_a_records(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "A", lifetime=3)

        ip_list = []

        for answer in answers:
            ip = answer.to_text()

            if ip not in ip_list:
                ip_list.append(ip)

        return ip_list

    except Exception:
        return []


def _resolve_count(domain: str, record_type: str) -> int:
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=3)
        return len(answers)
    except Exception:
        return 0


def get_dns_info(db: Session, url: str) -> dict:
    domain = extract_domain(url)

    if not domain:
        return {
            "domain": "",
            "cache_hit": False,
            "dns_available": False,
            "has_mx": False,
            "mx_count": 0,
            "ns_count": 0,
            "a_count": 0,
            "ip_count": 0,
            "resolved_ip": None,
            "is_private_ip": None,
        }

    cached = get_cached_dns(db, domain)

    if cached and cached.expires_at > datetime.utcnow():
        cached_data = parse_cached_raw_data(cached.raw_data)

        return {
            "domain": domain,
            "cache_hit": True,
            "dns_available": cached_data.get("dns_available", False),
            "has_mx": cached_data.get("has_mx", False),
            "mx_count": cached_data.get("mx_count", 0),
            "ns_count": cached_data.get("ns_count", 0),
            "a_count": cached_data.get("a_count", 0),
            "ip_count": cached_data.get("ip_count", 0),
            "resolved_ip": cached_data.get("resolved_ip"),
            "is_private_ip": cached_data.get("is_private_ip"),
        }

    try:
        mx_count = _resolve_count(domain, "MX")
        ns_count = _resolve_count(domain, "NS")

        ip_list = resolve_a_records(domain)

        a_count = len(ip_list)
        ip_count = len(ip_list)

        resolved_ip = ip_list[0] if ip_list else None

        is_private_ip = None

        if resolved_ip:
            try:
                is_private_ip = ipaddress.ip_address(resolved_ip).is_private
            except Exception:
                is_private_ip = None

        dns_available = (
            mx_count > 0
            or ns_count > 0
            or a_count > 0
        )

        raw_data = json.dumps(
            {
                "dns_available": dns_available,
                "has_mx": mx_count > 0,
                "mx_count": mx_count,
                "ns_count": ns_count,
                "a_count": a_count,
                "ip_count": ip_count,
                "resolved_ip": resolved_ip,
                "is_private_ip": is_private_ip,
            }
        )

        save_dns_cache(db, domain, raw_data)

        return {
            "domain": domain,
            "cache_hit": False,
            "dns_available": dns_available,
            "has_mx": mx_count > 0,
            "mx_count": mx_count,
            "ns_count": ns_count,
            "a_count": a_count,
            "ip_count": ip_count,
            "resolved_ip": resolved_ip,
            "is_private_ip": is_private_ip,
        }

    except Exception as e:
        print(f"[DNS ERROR] domain={domain}, error={e}")

        raw_data = json.dumps(
            {
                "dns_available": False,
                "has_mx": False,
                "mx_count": 0,
                "ns_count": 0,
                "a_count": 0,
                "ip_count": 0,
                "resolved_ip": None,
                "is_private_ip": None,
            }
        )

        save_dns_cache(db, domain, raw_data, ttl_hours=1)

        return {
            "domain": domain,
            "cache_hit": False,
            "dns_available": False,
            "has_mx": False,
            "mx_count": 0,
            "ns_count": 0,
            "a_count": 0,
            "ip_count": 0,
            "resolved_ip": None,
            "is_private_ip": None,
        }