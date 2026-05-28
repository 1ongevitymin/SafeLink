from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class UrlReportCreate(BaseModel):
    url: str
    reason: Optional[str] = None


class UrlReportStatusUpdate(BaseModel):
    status: str
    policy_action: Optional[str] = None
    # None / "blacklist" / "whitelist"


class UrlReportResponse(BaseModel):
    id: int
    reporter_user_id: Optional[int] = None
    url: str
    normalized_url: str
    reason: Optional[str] = None
    status: str
    reviewed_by: Optional[int] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime

    class Config:
        from_attributes = True

class UrlReportRecommendation(BaseModel):
    normalized_url: str
    report_count: int
    latest_reported_at: datetime | None = None
    recommended_action: str = "blacklist"
    reason: str

    class Config:
        from_attributes = True