from datetime import datetime
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.user import User
from app.models.scan_result import ScanResult
from app.models.admin_log import AdminLog
from app.models.scan_result import ScanResult
from app.models.admin_log import AdminLog
from app.models.url_policy import UrlPolicy
from app.models.url_report import UrlReport

def create_admin_log(
    db: Session,
    admin_user_id: int,
    action: str,
    target_type: str | None = None,
    target_id: int | None = None,
    target_value: str | None = None,
    detail: str | None = None,
):
    log = AdminLog(
        admin_user_id=admin_user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        target_value=target_value,
        detail=detail,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return log


def get_all_users(db: Session, skip: int = 0, limit: int = 20):
    return db.query(User).order_by(User.id.desc()).offset(skip).limit(limit).all()


def get_user_detail(db: Session, user_id: int):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return None

    total_scans = db.query(func.count(ScanResult.id)).filter(ScanResult.user_id == user_id).scalar() or 0
    phishing_scans = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.user_id == user_id, ScanResult.prediction_label == "phishing")
        .scalar()
        or 0
    )
    safe_scans = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.user_id == user_id, ScanResult.prediction_label == "safe")
        .scalar()
        or 0
    )

    return {
        "id": user.id,
        "email": user.email,
        "username": getattr(user, "username", None),
        "is_admin": user.is_admin,
        "is_active": user.is_active,
        "is_blocked": user.is_blocked,
        "created_at": user.created_at,
        "updated_at": user.updated_at,
        "total_scans": total_scans,
        "phishing_scans": phishing_scans,
        "safe_scans": safe_scans,
    }


def update_user_status(
    db: Session,
    user: User,
    is_active: bool | None = None,
    is_blocked: bool | None = None,
):
    if is_active is not None:
        user.is_active = is_active

    if is_blocked is not None:
        user.is_blocked = is_blocked

    db.commit()
    db.refresh(user)
    return user


def get_dashboard_summary(db: Session):
    total_users = db.query(func.count(User.id)).scalar() or 0
    active_users = db.query(func.count(User.id)).filter(User.is_active.is_(True)).scalar() or 0
    blocked_users = db.query(func.count(User.id)).filter(User.is_blocked.is_(True)).scalar() or 0

    total_scans = db.query(func.count(ScanResult.id)).scalar() or 0

    phishing_scans = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.prediction_label == "phishing")
        .scalar()
        or 0
    )

    safe_scans = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.prediction_label == "safe")
        .scalar()
        or 0
    )

    suspicious_scans = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.prediction_label == "suspicious")
        .scalar()
        or 0
    )

    blacklist_hits = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.rule_reasons == "policy_blacklist")
        .scalar()
        or 0
    )

    whitelist_hits = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.rule_reasons == "policy_whitelist")
        .scalar()
        or 0
    )

    new_domain_scans = (
        db.query(func.count(ScanResult.id))
        .filter(ScanResult.is_new_domain.is_(True))
        .scalar()
        or 0
    )

    avg_analysis_time_ms = (
        db.query(func.avg(ScanResult.analysis_duration_ms)).scalar()
        or 0
    )

    phishing_ratio = (phishing_scans / total_scans) if total_scans > 0 else 0.0
    new_domain_ratio = (new_domain_scans / total_scans) if total_scans > 0 else 0.0

    return {
        "total_users": total_users,
        "active_users": active_users,
        "blocked_users": blocked_users,

        "total_scans": total_scans,
        "phishing_scans": phishing_scans,
        "safe_scans": safe_scans,
        "suspicious_scans": suspicious_scans,

        "blacklist_hits": blacklist_hits,
        "whitelist_hits": whitelist_hits,
        "new_domain_scans": new_domain_scans,

        "phishing_ratio": round(phishing_ratio, 4),
        "new_domain_ratio": round(new_domain_ratio, 4),
        "avg_analysis_time_ms": round(float(avg_analysis_time_ms), 2),
    }

def get_all_scans(
    db: Session,
    skip: int = 0,
    limit: int = 20,
    user_id: int | None = None,
    prediction_label: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
):
    query = db.query(ScanResult)

    if user_id:
        query = query.filter(ScanResult.user_id == user_id)

    if prediction_label:
        query = query.filter(ScanResult.prediction_label == prediction_label)

    if start_date:
        query = query.filter(ScanResult.created_at >= start_date)

    if end_date:
        query = query.filter(ScanResult.created_at <= end_date)

    return (
        query
        .order_by(ScanResult.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


def get_admin_logs(
    db: Session,
    skip: int = 0,
    limit: int = 20,
    admin_user_id: int | None = None,
    action: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
):
    query = db.query(AdminLog)

    if action:
        query = query.filter(AdminLog.action.ilike(f"%{action}%"))

    if admin_user_id:
        query = query.filter(AdminLog.admin_user_id == admin_user_id)

    if start_date:
        query = query.filter(AdminLog.created_at >= start_date)

    if end_date:
        query = query.filter(AdminLog.created_at <= end_date)

    return (
        query
        .order_by(AdminLog.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
   