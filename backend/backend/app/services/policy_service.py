from urllib.parse import urlparse
import time
from sqlalchemy.orm import Session

from app.models.url_policy import UrlPolicy


_POLICY_CACHE = {
    "expires_at": 0,
    "items": [],
}

POLICY_CACHE_TTL_SECONDS = 15


def invalidate_policy_cache():
    _POLICY_CACHE["expires_at"] = 0
    _POLICY_CACHE["items"] = []


def load_active_policies(db: Session, force_refresh: bool = False):
    now = time.time()

    if not force_refresh and _POLICY_CACHE["expires_at"] > now:
        return _POLICY_CACHE["items"]

    policies = (
        db.query(UrlPolicy)
        .filter(UrlPolicy.is_active == True)
        .order_by(UrlPolicy.id.desc())
        .all()
    )

    _POLICY_CACHE["items"] = policies
    _POLICY_CACHE["expires_at"] = now + POLICY_CACHE_TTL_SECONDS
    return policies


def get_policies(
    db: Session,
    keyword: str | None = None,
    policy_type: str | None = None,
    is_active: bool | None = None,
    sort_by: str = "created_at",
    order: str = "desc",
):
    query = db.query(UrlPolicy)

    if keyword:
        query = query.filter(UrlPolicy.pattern.ilike(f"%{keyword}%"))

    if policy_type:
        query = query.filter(UrlPolicy.policy_type == policy_type)

    if is_active is not None:
        query = query.filter(UrlPolicy.is_active == is_active)

    sort_map = {
        "id": UrlPolicy.id,
        "pattern": UrlPolicy.pattern,
        "created_at": UrlPolicy.created_at,
    }

    sort_column = sort_map.get(sort_by, UrlPolicy.created_at)

    if order == "asc":
        query = query.order_by(sort_column.asc())
    else:
        query = query.order_by(sort_column.desc())

    return query.all()

def get_policy_by_id(db: Session, policy_id: int):
    return db.query(UrlPolicy).filter(UrlPolicy.id == policy_id).first()


def create_policy(
    db: Session,
    created_by: int,
    policy_type: str,
    match_type: str,
    pattern: str,
    description: str | None = None,
):
    policy = UrlPolicy(
        policy_type=policy_type,
        match_type=match_type,
        pattern=pattern.strip().lower(),
        description=description,
        created_by=created_by,
        updated_by=created_by,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


def update_policy(
    db: Session,
    policy: UrlPolicy,
    updated_by: int,
    policy_type: str | None = None,
    match_type: str | None = None,
    pattern: str | None = None,
    description: str | None = None,
    is_active: bool | None = None,
):
    if policy_type is not None:
        policy.policy_type = policy_type
    if match_type is not None:
        policy.match_type = match_type
    if pattern is not None:
        policy.pattern = pattern.strip().lower()
    if description is not None:
        policy.description = description
    if is_active is not None:
        policy.is_active = is_active

    policy.updated_by = updated_by

    db.commit()
    db.refresh(policy)
    return policy


def delete_policy(db: Session, policy: UrlPolicy):
    db.delete(policy)
    db.commit()


def extract_domain(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return (parsed.netloc or "").lower().replace("www.", "")


def normalize_url(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    scheme = (parsed.scheme or "http").lower()
    netloc = (parsed.netloc or "").lower().replace("www.", "")
    path = parsed.path or "/"
    return f"{scheme}://{netloc}{path}"


def match_policy(db: Session, url: str):
    normalized_url = normalize_url(url.strip().lower())
    domain = extract_domain(normalized_url)

    policies = load_active_policies(db)

    blacklist_policies = [p for p in policies if p.policy_type == "blacklist"]
    whitelist_policies = [p for p in policies if p.policy_type == "whitelist"]

    for policy in blacklist_policies:
        pattern = (policy.pattern or "").strip().lower()

        if policy.match_type == "exact":
            if normalized_url == normalize_url(pattern):
                return policy

        elif policy.match_type == "domain":
            policy_domain = extract_domain(pattern)
            if domain == policy_domain or domain.endswith("." + policy_domain):
                return policy

    for policy in whitelist_policies:
        pattern = (policy.pattern or "").strip().lower()

        if policy.match_type == "exact":
            if normalized_url == normalize_url(pattern):
                return policy

        elif policy.match_type == "domain":
            policy_domain = extract_domain(pattern)
            if domain == policy_domain or domain.endswith("." + policy_domain):
                return policy

    return None