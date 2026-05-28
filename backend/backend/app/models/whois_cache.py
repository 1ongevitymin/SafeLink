from sqlalchemy import Column, Integer, String, Text, DateTime
from app.db.database import Base


class WhoisCache(Base):
    __tablename__ = "whois_cache"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, unique=True, index=True, nullable=False)
    raw_data = Column(Text, nullable=True)
    fetched_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=False)