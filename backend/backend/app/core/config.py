from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str

    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440

    SMTP_HOST: str
    SMTP_PORT: int
    SMTP_USER: str
    SMTP_PASSWORD: str
    EMAIL_FROM: str

    REPORT_SCHEDULE_HOUR: int = 9
    REPORT_SCHEDULE_MINUTE: int = 0
    REPORT_RECENT_SCAN_LIMIT: int = 5

    SAFE_BROWSING_ENABLED: bool = False
    SAFE_BROWSING_API_KEY: str = ""
    SAFE_BROWSING_TIMEOUT: int = 3
    SAFE_BROWSING_CLIENT_ID: str = "safelink"
    SAFE_BROWSING_CLIENT_VERSION: str = "0.1.0"

    WHOIS_CACHE_TTL_HOURS: int = 24

    # Groq AI 리포트
    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "llama-3.3-70b-versatile"
    GROQ_REPORT_ENABLED: bool = True

    class Config:
        env_file = ".env"


settings = Settings()
