from sqlalchemy import Column, Integer, Text, String, DateTime, ForeignKey, func
from app.db.database import Base


class UrlReport(Base):
    __tablename__ = "url_reports"

    id = Column(Integer, primary_key=True, index=True)

    reporter_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)

    url = Column(Text, nullable=False)
    normalized_url = Column(Text, nullable=False, index=True)
    reason = Column(Text, nullable=True)

    # pending / reviewed / accepted / rejected
    status = Column(String(20), nullable=False, default="pending", index=True)

    reviewed_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)