from fastapi import APIRouter, Depends
from app.core.dependencies import get_current_user
from app.schemas.auth import UserMeResponse
from fastapi import HTTPException, status
from sqlalchemy.orm import Session
from app.db.database import get_db
from app.core.security import verify_password, hash_password
from app.schemas.auth import ChangePasswordRequest
from app.routers.auth import validate_password
from app.models.user import User

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserMeResponse)
def get_me(current_user = Depends(get_current_user)):
    return current_user


@router.put("/change-password")
def change_password(
    request: ChangePasswordRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    # 1. 기존 비밀번호 확인
    if not verify_password(request.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect"
        )

    # 2. 새 비밀번호 정책 검사
    validate_password(request.new_password)

    # 3. 동일 비밀번호 방지
    if verify_password(request.new_password, current_user.password_hash):
        raise HTTPException(
            status_code=400,
            detail="New password must be different from current password"
        )

    # 4. 해시 후 저장
    current_user.password_hash = hash_password(request.new_password)

    db.commit()

    return {"message": "Password updated successfully"}