from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class AdminLogResponse(BaseModel):
    id: int
    admin_user_id: int
    action: str
    target_type: Optional[str] = None
    target_id: Optional[int] = None
    target_value: Optional[str] = None
    detail: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True