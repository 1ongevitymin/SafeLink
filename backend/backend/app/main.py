import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.db.database import engine, Base

from app.models.user import User
from app.models.scan_result import ScanResult
from app.models.whois_cache import WhoisCache
from app.models.admin_log import AdminLog
from app.models.url_policy import UrlPolicy
from app.models.url_report import UrlReport

from app.routers.scan import router as scan_router
from app.routers.history import router as history_router
from app.routers.dashboard import router as dashboard_router
from app.routers.auth import router as auth_router
from app.routers.user import router as user_router
from app.routers.admin import router as admin_router

from app.core.scheduler import start_scheduler, shutdown_scheduler
from app.routers.report import router as report_router


app = FastAPI(
    title="SafeLink API",
    version="0.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],  # React 개발 서버
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

Base.metadata.create_all(bind=engine)

app.include_router(scan_router, prefix="/api")
app.include_router(history_router, prefix="/api")
app.include_router(dashboard_router, prefix="/api")
app.include_router(auth_router, prefix="/api")
app.include_router(user_router, prefix="/api")
app.include_router(admin_router, prefix="/api")
app.include_router(report_router, prefix="/api")

@app.on_event("startup")
def on_startup():
    start_scheduler()


@app.on_event("shutdown")
def on_shutdown():
    shutdown_scheduler()


@app.get("/api/health")
def health_check():
    return {"status": "ok"}


@app.get("/api/db-check")
def db_check():
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"database": "connected"}