from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, ForeignKey, func
from app.db.database import Base


class UrlPolicy(Base):
    __tablename__ = "url_policies"

    id = Column(Integer, primary_key=True, index=True)

    # whitelist / blacklist
    policy_type = Column(String(20), nullable=False, index=True)

    # exact / domain
    match_type = Column(String(20), nullable=False, index=True)

    pattern = Column(Text, nullable=False, index=True)
    description = Column(Text, nullable=True)

    is_active = Column(Boolean, default=True, nullable=False, index=True)

    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    updated_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )