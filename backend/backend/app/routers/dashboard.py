from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.db.database import get_db
from app.models.user import User
from app.schemas.dashboard import (
    DashboardSummaryResponse,
    MonthlyScoreResponse,
    WeeklyScoreResponse,
)
from app.services.stats_service import (
    get_user_scan_summary,
    get_user_monthly_score,
    get_user_weekly_score,
)

from sqlalchemy import desc

from app.models.url_policy import UrlPolicy
from app.schemas.dashboard import (
    CommunityDbResponse,
    CommunityDbItem,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    summary = get_user_scan_summary(db, current_user.id)

    return DashboardSummaryResponse(
        total_scans=summary["total_scans"],
        phishing_count=summary["phishing_count"],
        suspicious_count=summary["suspicious_count"],
        safe_count=summary["safe_count"]
    )

@router.get("/monthly-score", response_model=MonthlyScoreResponse)
def get_monthly_score(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    data = get_user_monthly_score(db, current_user.id)

    return MonthlyScoreResponse(data=data)

@router.get("/community-db", response_model=CommunityDbResponse)
def get_community_db(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    blacklist = (
        db.query(UrlPolicy)
        .filter(
            UrlPolicy.policy_type == "blacklist",
            UrlPolicy.is_active == True
        )
        .order_by(desc(UrlPolicy.created_at))
        .limit(10)
        .all()
    )

    whitelist = (
        db.query(UrlPolicy)
        .filter(
            UrlPolicy.policy_type == "whitelist",
            UrlPolicy.is_active == True
        )
        .order_by(desc(UrlPolicy.created_at))
        .limit(10)
        .all()
    )

    blacklist_count = (
        db.query(UrlPolicy)
        .filter(
            UrlPolicy.policy_type == "blacklist",
            UrlPolicy.is_active == True
        )
        .count()
    )

    whitelist_count = (
        db.query(UrlPolicy)
        .filter(
            UrlPolicy.policy_type == "whitelist",
            UrlPolicy.is_active == True
        )
        .count()
    )

    return {
        "blacklist_count": blacklist_count,
        "whitelist_count": whitelist_count,
        "recent_blacklist": [
            {
                "id": item.id,
                "pattern": item.pattern,
                "policy_type": item.policy_type,
                "description": item.description,
                "created_at": item.created_at.isoformat(),
            }
            for item in blacklist
        ],
        "recent_whitelist": [
            {
                "id": item.id,
                "pattern": item.pattern,
                "policy_type": item.policy_type,
                "description": item.description,
                "created_at": item.created_at.isoformat(),
            }
            for item in whitelist
        ],
    }
@router.get("/weekly-score", response_model=WeeklyScoreResponse)
def get_weekly_score(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    data = get_user_weekly_score(db, current_user.id)

    return WeeklyScoreResponse(data=data)