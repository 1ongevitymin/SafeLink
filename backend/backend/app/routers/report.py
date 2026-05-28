from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.url_policy import UrlPolicy
from app.models.url_report import UrlReport
from app.schemas.url_report import UrlReportCreate, UrlReportResponse
from app.services.url_normalizer import normalize_url

router = APIRouter(
    prefix="/report",
    tags=["Report"],
)


def extract_domain(normalized_url: str) -> str:
    parsed = urlparse(normalized_url)
    domain = parsed.netloc.lower()

    if domain.startswith("www."):
        domain = domain[4:]

    return domain


@router.post("", response_model=UrlReportResponse)
def create_url_report(
    request: UrlReportCreate,
    db: Session = Depends(get_db),
):
    normalized_url = normalize_url(request.url)
    domain = extract_domain(normalized_url)

    existing_policy = (
        db.query(UrlPolicy)
        .filter(
            UrlPolicy.pattern == domain,
            UrlPolicy.policy_type.in_(["whitelist", "blacklist"]),
            UrlPolicy.is_active == True,
        )
        .first()
    )

    if existing_policy:
        raise HTTPException(
            status_code=400,
            detail="이미 화이트리스트 또는 블랙리스트에 등록된 URL은 신고할 수 없습니다.",
        )

    report = UrlReport(
        reporter_user_id=None,
        url=request.url,
        normalized_url=normalized_url,
        reason=request.reason,
        status="pending",
    )

    db.add(report)
    db.commit()
    db.refresh(report)

    return report