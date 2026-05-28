import subprocess
from pathlib import Path

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from app.core.config import settings
from app.db.database import SessionLocal
from app.models.user import User
from app.services.stats_service import (
    get_user_scan_summary,
    get_user_recent_scans,
)
from app.services.report_service import render_stats_report_html
from app.services.email_service import send_html_email


scheduler = BackgroundScheduler(timezone="Asia/Seoul")


def send_scheduled_report_emails():
    db = SessionLocal()

    try:
        users = db.query(User).filter(
            User.email.isnot(None),
            User.email.not_like("%@example.com")
        ).all()

        for user in users:
            try:
                summary = get_user_scan_summary(db, user.id)
                recent_scans = get_user_recent_scans(
                    db,
                    user.id,
                    limit=settings.REPORT_RECENT_SCAN_LIMIT,
                )

                html_body = render_stats_report_html(
                    user_name=user.name or "사용자",
                    summary=summary,
                    recent_scans=recent_scans,
                    report_label="일일 통계 리포트",
                )

                send_html_email(
                    to_email=user.email,
                    subject="[SafeLink] 일일 URL 검사 통계 리포트",
                    html_body=html_body,
                )

                print(f"[Scheduler] report sent to {user.email}")

            except Exception as e:
                print(f"[Scheduler] failed for user {user.email}: {e}")

    finally:
        db.close()


def trigger_retrain():
    """
    매일 새벽 3시에 AI 재학습 파이프라인 실행.
    실제 재학습 조건 판단은 retrain_pipeline.py에서 처리함.
    """
    try:
        project_root = Path(__file__).resolve().parents[3]
        retrain_file = project_root / "retrain_pipeline.py"

        if not retrain_file.exists():
            print(f"[Retrain] skipped: retrain_pipeline.py not found at {retrain_file}")
            return

        result = subprocess.run(
            ["python", "retrain_pipeline.py"],
            cwd=project_root,
            capture_output=True,
            text=True,
        )

        print("[Retrain] stdout:", result.stdout)

        if result.returncode != 0:
            print("[Retrain] 오류:", result.stderr)
        else:
            print("[Retrain] completed successfully")

    except Exception as e:
        print(f"[Retrain] 실행 실패: {e}")


def start_scheduler():
    if scheduler.running:
        return

    scheduler.add_job(
        send_scheduled_report_emails,
        CronTrigger(
            hour=settings.REPORT_SCHEDULE_HOUR,
            minute=settings.REPORT_SCHEDULE_MINUTE,
        ),
        id="daily_report_email_job",
        replace_existing=True,
    )

    scheduler.add_job(
        trigger_retrain,
        CronTrigger(hour=3, minute=0),
        id="daily_retrain_check_job",
        replace_existing=True,
    )

    scheduler.start()
    print("[Scheduler] started")


def shutdown_scheduler():
    if scheduler.running:
        scheduler.shutdown()
        print("[Scheduler] stopped")