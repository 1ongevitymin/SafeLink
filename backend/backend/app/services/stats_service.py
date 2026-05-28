from datetime import datetime
from sqlalchemy.orm import Session

from app.models.scan_result import ScanResult
from sqlalchemy import func

def get_user_scan_summary(db: Session, user_id: int) -> dict:
    total_scans = db.query(ScanResult).filter(
        ScanResult.user_id == user_id
    ).count()

    phishing_count = db.query(ScanResult).filter(
        ScanResult.user_id == user_id,
        ScanResult.prediction_label == "phishing"
    ).count()

    suspicious_count = db.query(ScanResult).filter(
        ScanResult.user_id == user_id,
        ScanResult.prediction_label == "suspicious"
    ).count()

    safe_count = db.query(ScanResult).filter(
        ScanResult.user_id == user_id,
        ScanResult.prediction_label == "safe"
    ).count()

    return {
        "total_scans": total_scans,
        "phishing_count": phishing_count,
        "suspicious_count": suspicious_count,
        "safe_count": safe_count,
    }


def get_user_recent_scans(db: Session, user_id: int, limit: int = 5):
    results = (
        db.query(ScanResult)
        .filter(ScanResult.user_id == user_id)
        .order_by(ScanResult.created_at.desc())
        .limit(limit)
        .all()
    )
    return results


def get_user_scan_summary_by_period(
    db: Session,
    user_id: int,
    start_dt: datetime,
    end_dt: datetime,
) -> dict:
    base_query = db.query(ScanResult).filter(
        ScanResult.user_id == user_id,
        ScanResult.created_at >= start_dt,
        ScanResult.created_at < end_dt,
    )

    total_scans = base_query.count()

    phishing_count = base_query.filter(
        ScanResult.prediction_label == "phishing"
    ).count()

    suspicious_count = base_query.filter(
        ScanResult.prediction_label == "suspicious"
    ).count()

    safe_count = base_query.filter(
        ScanResult.prediction_label == "safe"
    ).count()

    return {
        "total_scans": total_scans,
        "phishing_count": phishing_count,
        "suspicious_count": suspicious_count,
        "safe_count": safe_count,
        "start_dt": start_dt,
        "end_dt": end_dt,
    }

def get_user_monthly_score(db: Session, user_id: int):
    results = (
        db.query(
            func.date_trunc('month', ScanResult.created_at).label("month"),
            ScanResult.prediction_label
        )
        .filter(ScanResult.user_id == user_id)
        .all()
    )

    score_map = {
        "safe": 1,
        "suspicious": 0.5,
        "phishing": 0
    }

    monthly_data = {}

    for row in results:
        month = row.month.strftime("%Y-%m")
        score = score_map.get(row.prediction_label, 0)

        if month not in monthly_data:
            monthly_data[month] = []

        monthly_data[month].append(score)

    response = []

    for month in sorted(monthly_data.keys()):
        scores = monthly_data[month]
        avg_score = sum(scores) / len(scores) * 100

        response.append({
            "month": month,
            "score": round(avg_score, 2)
        })

    return response

def get_user_weekly_score(db: Session, user_id: int):
    results = (
        db.query(
            func.date_trunc('week', ScanResult.created_at).label("week"),
            ScanResult.prediction_label
        )
        .filter(ScanResult.user_id == user_id)
        .all()
    )

    score_map = {
        "safe": 1,
        "suspicious": 0.5,
        "phishing": 0
    }

    weekly_data = {}

    for row in results:
        week = row.week.strftime("%Y-W%U")
        score = score_map.get(row.prediction_label, 0)

        if week not in weekly_data:
            weekly_data[week] = []

        weekly_data[week].append(score)

    response = []

    for week in sorted(weekly_data.keys()):
        scores = weekly_data[week]
        avg_score = sum(scores) / len(scores) * 100

        response.append({
            "week": week,
            "score": round(avg_score, 2)
        })

    return response