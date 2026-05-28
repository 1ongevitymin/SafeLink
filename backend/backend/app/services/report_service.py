from pathlib import Path
from datetime import datetime
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.url_report import UrlReport


BASE_DIR = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = BASE_DIR / "templates"


env = Environment(
    loader=FileSystemLoader(TEMPLATE_DIR),
    autoescape=select_autoescape(["html", "xml"])
)


def format_datetime(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def build_recent_scan_rows(recent_scans) -> list[dict]:
    rows = []

    for scan in recent_scans:
        rows.append({
            "created_at": format_datetime(scan.created_at),
            "url": scan.url,
            "prediction_label": scan.prediction_label,
            "risk_score": scan.risk_score,
        })

    return rows


def render_stats_report_html(
    user_name: str,
    summary: dict,
    recent_scans,
    report_label: str = "정기 통계 리포트",
) -> str:
    template = env.get_template("email/stats_report.html")

    start_dt = summary.get("start_dt")
    end_dt = summary.get("end_dt")

    if start_dt and end_dt:
        period_text = f"{format_datetime(start_dt)} ~ {format_datetime(end_dt)}"
    else:
        period_text = "전체 누적 통계"

    html = template.render(
        user_name=user_name,
        report_label=report_label,
        period_text=period_text,
        total_scans=summary.get("total_scans", 0),
        phishing_count=summary.get("phishing_count", 0),
        suspicious_count=summary.get("suspicious_count", 0),
        safe_count=summary.get("safe_count", 0),
        recent_scans=build_recent_scan_rows(recent_scans),
        generated_at=format_datetime(datetime.now()),
    )

    return html


def get_all_reports(
    db: Session,
    skip: int = 0,
    limit: int = 20,
    status: str | None = None,
):
    query = db.query(UrlReport)

    if status:
        query = query.filter(UrlReport.status == status)

    return (
        query
        .order_by(UrlReport.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

def get_blacklist_recommendations(
    db: Session,
    min_reports: int = 3,
):
    rows = (
        db.query(
            UrlReport.normalized_url.label("normalized_url"),
            func.count(UrlReport.id).label("report_count"),
            func.max(UrlReport.created_at).label("latest_reported_at"),
        )
        .filter(UrlReport.status == "pending")
        .group_by(UrlReport.normalized_url)
        .having(func.count(UrlReport.id) >= min_reports)
        .order_by(func.count(UrlReport.id).desc())
        .all()
    )

    return [
        {
            "normalized_url": row.normalized_url,
            "report_count": row.report_count,
            "latest_reported_at": row.latest_reported_at,
            "recommended_action": "blacklist",
            "reason": f"동일 URL 신고 {row.report_count}회 이상으로 블랙리스트 등록 검토 권장",
        }
        for row in rows
    ]