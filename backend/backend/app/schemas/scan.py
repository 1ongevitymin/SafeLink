from pydantic import BaseModel, Field, field_validator
from datetime import datetime
from typing import Optional, List
import json


class URLScanRequest(BaseModel):
    url: str = Field(..., example="http://example.com")


class URLScanResponse(BaseModel):
    id: int
    url: str
    normalized_url: str
    final_url: Optional[str] = None

    is_shortened: Optional[bool] = False
    resolve_failed: Optional[bool] = False
    is_redirected: Optional[bool] = False
    redirect_count: Optional[int] = 0
    redirect_chain: Optional[List[str]] = []
    resolver_status_code: Optional[int] = None
    resolver_error: Optional[str] = None

    resolver_duration_ms: Optional[int] = None
    prediction_label: str
    risk_score: float
    reason: Optional[str] = None
    model_version: Optional[str] = None

    safety_score: Optional[int] = None
    level: Optional[str] = None
    final_probability: Optional[float] = None
    base_probability: Optional[float] = None
    rule_reasons: Optional[str] = None

    analysis_duration_ms: Optional[int] = None

    whois_duration_ms: Optional[int] = None
    whois_available: bool = False
    whois_cache_hit: bool = False
    domain_age_days: Optional[int] = None
    is_new_domain: Optional[bool] = None

    dns_duration_ms: Optional[int] = None
    dns_available: bool = False
    dns_cache_hit: bool = False
    has_mx: Optional[bool] = None
    mx_count: Optional[int] = None
    ns_count: Optional[int] = None
    a_count: Optional[int] = None
    ip_count: Optional[int] = None
    resolved_ip: Optional[str] = None
    is_private_ip: Optional[bool] = None

    ssl_duration_ms: Optional[int] = None
    ssl_available: bool = False
    ssl_cache_hit: bool = False
    ssl_issuer: Optional[str] = None
    ssl_subject: Optional[str] = None
    ssl_valid_days: Optional[int] = None
    ssl_days_until_expiry: Optional[int] = None
    ssl_is_expired: Optional[bool] = None
    ssl_is_lets_encrypt: Optional[bool] = None


    safe_browsing_hit: bool = False
    safe_browsing_threats: Optional[str] = None
    safe_browsing_available: bool = False
    safe_browsing_duration_ms: Optional[int] = None

    created_at: datetime

    url_score: Optional[int] = None
    html_score: Optional[int] = None
    final_score: Optional[int] = None
    risk_level: Optional[str] = None
    html_analysis: Optional[dict] = None
    html_available: Optional[bool] = None


    @field_validator("redirect_chain", mode="before")
    @classmethod
    def parse_redirect_chain(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except Exception:
                return []
        return v or []

    class Config:
        from_attributes = True