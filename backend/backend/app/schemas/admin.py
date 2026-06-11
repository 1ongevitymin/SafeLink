from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr
from typing import Optional
from datetime import datetime



class AdminUserListItem(BaseModel):
    id: int
    email: EmailStr
    username: Optional[str] = None
    is_admin: bool
    is_active: bool
    is_blocked: bool
    created_at: datetime

    class Config:
        from_attributes = True


class AdminUserDetail(BaseModel):
    id: int
    email: EmailStr
    username: Optional[str] = None
    is_admin: bool
    is_active: bool
    is_blocked: bool
    created_at: datetime
    updated_at: datetime

    total_scans: int = 0
    phishing_scans: int = 0
    safe_scans: int = 0

    class Config:
        from_attributes = True


class AdminUserStatusUpdate(BaseModel):
    is_active: Optional[bool] = None
    is_blocked: Optional[bool] = None
    reason: Optional[str] = None


class AdminDashboardSummary(BaseModel):
    total_users: int
    active_users: int
    blocked_users: int
    total_scans: int
    phishing_scans: int
    safe_scans: int
    phishing_ratio: float
    suspicious_scans: int
    blacklist_hits: int
    whitelist_hits: int
    new_domain_scans: int
    new_domain_ratio: float
    avg_analysis_time_ms: float


class AdminScanItem(BaseModel):
    id: int
    url: str
    normalized_url: str
    prediction_label: str
    risk_score: float
    user_id: Optional[int] = None   # int → Optional[int]
    created_at: datetime

    class Config:
        from_attributes = True