from sqlalchemy import Column, Integer, String, Boolean, DateTime, func
from app.db.database import Base


class EmailVerification(Base):
    __tablename__ = "email_verifications"

    id = Column(Integer, primary_key=True, index=True)

    email = Column(String, nullable=False, index=True)
    token = Column(String(255), nullable=False, unique=True, index=True)

    is_verified = Column(Boolean, default=False, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )