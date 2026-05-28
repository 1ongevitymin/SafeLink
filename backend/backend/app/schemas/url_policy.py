from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class UrlPolicyCreate(BaseModel):
    policy_type: str
    match_type: str
    pattern: str
    description: Optional[str] = None


class UrlPolicyUpdate(BaseModel):
    policy_type: Optional[str] = None
    match_type: Optional[str] = None
    pattern: Optional[str] = None
    description: Optional[str] = None
    is_active: Optional[bool] = None


class UrlPolicyResponse(BaseModel):
    id: int
    policy_type: str
    match_type: str
    pattern: str
    description: Optional[str] = None
    is_active: bool
    created_by: int
    updated_by: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True