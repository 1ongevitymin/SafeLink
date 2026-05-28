from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.user import User
from app.models.url_report import UrlReport
from app.core.dependencies import get_current_admin

from app.services.admin_service import (
    create_admin_log,
    get_all_users,
    get_dashboard_summary,
    get_user_detail,
    update_user_status,
    get_admin_logs,
    get_all_scans,
)

from app.services.policy_service import (
    create_policy,
    delete_policy,
    get_policies,
    get_policy_by_id,
    update_policy,
    invalidate_policy_cache,
)

from app.services.report_service import (
    get_all_reports,
    get_blacklist_recommendations,
)

from app.schemas.admin import (
    AdminDashboardSummary,
    AdminUserDetail,
    AdminUserListItem,
    AdminUserStatusUpdate,
    AdminScanItem,
)

from app.schemas.admin_log import AdminLogResponse

from app.schemas.url_policy import (
    UrlPolicyCreate,
    UrlPolicyResponse,
    UrlPolicyUpdate,
)


from app.schemas.url_report import (
    UrlReportResponse,
    UrlReportStatusUpdate,
    UrlReportRecommendation,
)

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
)


@router.get("/users", response_model=list[AdminUserListItem])
def admin_get_users(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    return get_all_users(db=db, skip=skip, limit=limit)


@router.get("/users/{user_id}", response_model=AdminUserDetail)
def admin_get_user_detail(
    user_id: int,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    result = get_user_detail(db=db, user_id=user_id)

    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return result


@router.patch("/users/{user_id}/status", response_model=AdminUserListItem)
def admin_update_user_status(
    user_id: int,
    payload: AdminUserStatusUpdate,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    updated_user = update_user_status(
        db=db,
        user=user,
        is_active=payload.is_active,
        is_blocked=payload.is_blocked,
    )

    create_admin_log(
        db=db,
        admin_user_id=current_admin.id,
        action="USER_STATUS_UPDATE",
        target_type="user",
        target_id=user.id,
        target_value=user.email,
        detail=payload.reason,
    )

    return updated_user


@router.get("/dashboard/summary", response_model=AdminDashboardSummary)
def admin_dashboard_summary(
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    return get_dashboard_summary(db=db)


@router.get("/policies", response_model=list[UrlPolicyResponse])
def admin_get_policies(
    keyword: str | None = Query(None),
    policy_type: str | None = Query(None),
    is_active: bool | None = Query(None),
    sort_by: str = Query("created_at"),
    order: str = Query("desc"),
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    return get_policies(
        db=db,
        keyword=keyword,
        policy_type=policy_type,
        is_active=is_active,
        sort_by=sort_by,
        order=order,
    )

@router.get("/policies/{policy_id}", response_model=UrlPolicyResponse)
def admin_get_policy_detail(
    policy_id: int,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    policy = get_policy_by_id(db=db, policy_id=policy_id)

    if not policy:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found",
        )

    return policy


@router.post(
    "/policies",
    response_model=UrlPolicyResponse,
    status_code=status.HTTP_201_CREATED,
)
def admin_create_policy(
    payload: UrlPolicyCreate,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    policy = create_policy(
        db=db,
        created_by=current_admin.id,
        policy_type=payload.policy_type,
        match_type=payload.match_type,
        pattern=payload.pattern,
        description=payload.description,
    )

    invalidate_policy_cache()

    create_admin_log(
        db=db,
        admin_user_id=current_admin.id,
        action="POLICY_CREATE",
        target_type="url_policy",
        target_id=policy.id,
        target_value=policy.pattern,
        detail=f"{policy.policy_type}/{policy.match_type}",
    )

    return policy


@router.patch("/policies/{policy_id}", response_model=UrlPolicyResponse)
def admin_update_policy(
    policy_id: int,
    payload: UrlPolicyUpdate,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    policy = get_policy_by_id(db=db, policy_id=policy_id)

    if not policy:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found",
        )

    updated_policy = update_policy(
        db=db,
        policy=policy,
        updated_by=current_admin.id,
        policy_type=payload.policy_type,
        match_type=payload.match_type,
        pattern=payload.pattern,
        description=payload.description,
        is_active=payload.is_active,
    )

    invalidate_policy_cache()

    create_admin_log(
        db=db,
        admin_user_id=current_admin.id,
        action="POLICY_UPDATE",
        target_type="url_policy",
        target_id=updated_policy.id,
        target_value=updated_policy.pattern,
        detail=updated_policy.policy_type,
    )

    return updated_policy


@router.delete("/policies/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
def admin_delete_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    policy = get_policy_by_id(db=db, policy_id=policy_id)

    if not policy:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found",
        )

    pattern = policy.pattern
    policy_type = policy.policy_type

    delete_policy(db=db, policy=policy)

    invalidate_policy_cache()

    create_admin_log(
        db=db,
        admin_user_id=current_admin.id,
        action="POLICY_DELETE",
        target_type="url_policy",
        target_id=policy_id,
        target_value=pattern,
        detail=policy_type,
    )

    return None


@router.get("/scans", response_model=list[AdminScanItem])
def admin_get_scans(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    user_id: int | None = Query(None),
    prediction_label: str | None = Query(None),
    start_date: str | None = Query(None),
    end_date: str | None = Query(None),
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    return get_all_scans(
        db=db,
        skip=skip,
        limit=limit,
        user_id=user_id,
        prediction_label=prediction_label,
        start_date=start_date,
        end_date=end_date,
    )


@router.get("/logs", response_model=list[AdminLogResponse])
def admin_get_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    admin_user_id: int | None = Query(None),
    action: str | None = Query(None),
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    return get_admin_logs(
        db=db,
        skip=skip,
        limit=limit,
        admin_user_id=admin_user_id,
        action=action,
    )


@router.get("/reports", response_model=list[UrlReportResponse])
def admin_get_reports(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    status: str | None = Query(None),
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    return get_all_reports(
        db=db,
        skip=skip,
        limit=limit,
        status=status,
    )


@router.get("/reports/{report_id}", response_model=UrlReportResponse)
def admin_get_report_detail(
    report_id: int,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    report = db.query(UrlReport).filter(UrlReport.id == report_id).first()

    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )

    return report


@router.patch("/reports/{report_id}/status", response_model=UrlReportResponse)
def admin_update_report_status(
    report_id: int,
    request: UrlReportStatusUpdate,
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    report = db.query(UrlReport).filter(UrlReport.id == report_id).first()

    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )

    allowed_status = ["pending", "reviewed", "accepted", "rejected"]

    if request.status not in allowed_status:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid report status",
        )

    allowed_policy_actions = [None, "blacklist", "whitelist"]

    if request.policy_action not in allowed_policy_actions:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid policy action",
        )

    report.status = request.status
    report.reviewed_by = current_admin.id
    report.reviewed_at = datetime.utcnow()

    created_policy = None

    if request.status == "accepted" and request.policy_action in ["blacklist", "whitelist"]:
        created_policy = create_policy(
            db=db,
            created_by=current_admin.id,
            policy_type=request.policy_action,
            match_type="domain",
            pattern=report.normalized_url,
            description=f"Created from user report #{report.id}: {report.reason or 'No reason'}",
        )

        invalidate_policy_cache()

        create_admin_log(
            db=db,
            admin_user_id=current_admin.id,
            action="POLICY_CREATE_FROM_REPORT",
            target_type="url_policy",
            target_id=created_policy.id,
            target_value=created_policy.pattern,
            detail=f"{created_policy.policy_type}/report_id={report.id}",
        )

    db.commit()
    db.refresh(report)

    create_admin_log(
        db=db,
        admin_user_id=current_admin.id,
        action="REPORT_STATUS_UPDATE",
        target_type="url_report",
        target_id=report.id,
        target_value=report.normalized_url,
        detail=f"status={report.status}, policy_action={request.policy_action}",
    )

    return report

@router.get(
    "/reports/recommendations/blacklist",
    response_model=list[UrlReportRecommendation],
)
def admin_get_blacklist_recommendations(
    min_reports: int = Query(3, ge=1),
    db: Session = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
):
    result = get_blacklist_recommendations(
        db=db,
        min_reports=min_reports,
    )

    create_admin_log(
        db=db,
        admin_user_id=current_admin.id,
        action="RECOMMENDATION_VIEW",
        target_type="url_report",
        detail=f"min_reports={min_reports}",
    )

    return result