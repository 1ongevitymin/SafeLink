from pydantic import BaseModel, EmailStr


class ReportEmailRequest(BaseModel):
    scan_id: int
    email: EmailStr