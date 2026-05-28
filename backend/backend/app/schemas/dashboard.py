from pydantic import BaseModel
from typing import List
from pydantic import BaseModel
from typing import List

class DashboardSummaryResponse(BaseModel):
    total_scans: int
    phishing_count: int
    suspicious_count: int
    safe_count: int

class MonthlyScoreItem(BaseModel):
    month: str
    score: float


class MonthlyScoreResponse(BaseModel):
    data: List[MonthlyScoreItem]

class WeeklyScoreItem(BaseModel):
    week: str
    score: float


class WeeklyScoreResponse(BaseModel):
    data: List[WeeklyScoreItem]

class CommunityDbItem(BaseModel):
    id: int
    pattern: str
    policy_type: str
    description: str | None = None
    created_at: str


class CommunityDbResponse(BaseModel):
    blacklist_count: int
    whitelist_count: int
    recent_blacklist: List[CommunityDbItem]
    recent_whitelist: List[CommunityDbItem]