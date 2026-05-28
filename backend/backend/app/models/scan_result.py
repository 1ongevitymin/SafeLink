from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Text, Boolean
from sqlalchemy.sql import func
from app.db.database import Base


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)

    url = Column(String, nullable=False)
    normalized_url = Column(String, nullable=False)

    final_url = Column(String, nullable=True)
    is_redirected = Column(Boolean, default=False)
    redirect_count = Column(Integer, default=0)
    redirect_chain = Column(Text, nullable=True)
    resolver_duration_ms = Column(Integer, nullable=True)
    resolver_status_code = Column(Integer, nullable=True)
    resolver_error = Column(Text, nullable=True)

    is_shortened = Column(Boolean, default=False)
    resolve_failed = Column(Boolean, default=False)

    prediction_label = Column(String, nullable=False)
    risk_score = Column(Float, nullable=False)
    reason = Column(Text, nullable=True)
    model_version = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    analysis_duration_ms = Column(Integer, nullable=True)

    whois_duration_ms = Column(Integer, nullable=True)
    whois_available = Column(Boolean, default=False)
    whois_cache_hit = Column(Boolean, default=False)
    domain_age_days = Column(Integer, nullable=True)
    is_new_domain = Column(Boolean, nullable=True)

    dns_duration_ms = Column(Integer, nullable=True)
    dns_available = Column(Boolean, default=False)
    dns_cache_hit = Column(Boolean, default=False)
    has_mx = Column(Boolean, nullable=True)
    mx_count = Column(Integer, nullable=True)
    ns_count = Column(Integer, nullable=True)
    a_count = Column(Integer, nullable=True)
    ip_count = Column(Integer, nullable=True)
    resolved_ip = Column(String, nullable=True)
    is_private_ip = Column(Boolean, nullable=True)

    ssl_duration_ms = Column(Integer, nullable=True)
    ssl_available = Column(Boolean, default=False)
    ssl_cache_hit = Column(Boolean, default=False)
    ssl_issuer = Column(String, nullable=True)
    ssl_subject = Column(String, nullable=True)
    ssl_valid_days = Column(Integer, nullable=True)
    ssl_days_until_expiry = Column(Integer, nullable=True)
    ssl_is_expired = Column(Boolean, nullable=True)
    ssl_is_lets_encrypt = Column(Boolean, nullable=True)

    safe_browsing_hit = Column(Boolean, default=False)
    safe_browsing_threats = Column(String, nullable=True)
    safe_browsing_available = Column(Boolean, default=False)
    safe_browsing_duration_ms = Column(Integer, nullable=True)

    safety_score = Column(Integer, nullable=True)
    level = Column(String, nullable=True)
    final_probability = Column(Float, nullable=True)
    base_probability = Column(Float, nullable=True)
    rule_reasons = Column(Text, nullable=True)

    list_type = Column(String, nullable=True)
    decision_source = Column(String, default="ai")
    matched_keyword = Column(String, nullable=True)

    # AI 자연어 리포트 (Gemini 생성, 캐싱용)
    ai_report = Column(Text, nullable=True)