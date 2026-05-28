from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user, get_optional_user
from app.db.database import get_db
from app.models.scan_result import ScanResult
from app.models.user import User
from app.schemas.scan import URLScanResponse

router = APIRouter(prefix="/history", tags=["history"])


@router.get("", response_model=list[URLScanResponse])
def get_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    results = (
        db.query(ScanResult)
        .filter(ScanResult.user_id == current_user.id)
        .order_by(ScanResult.created_at.desc())
        .all()
    )
    return results


@router.get("/{scan_id}", response_model=URLScanResponse)
def get_history_detail(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user)
):
    result = (
        db.query(ScanResult)
        .filter(ScanResult.id == scan_id)
        .first()
    )

    if not result:
        raise HTTPException(status_code=404, detail="Scan result not found")

    if result.user_id is not None:
        if current_user is None:
            raise HTTPException(status_code=403, detail="Login required")

        if result.user_id != current_user.id:
            raise HTTPException(status_code=403, detail="Access denied")

    return result