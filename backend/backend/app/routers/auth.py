import re

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from google.oauth2 import id_token
from google.auth.transport import requests as google_requests

from app.db.database import get_db
from app.models.user import User
from app.models.email_verification import EmailVerification
from app.schemas.auth import (
    SignupRequest,
    TokenResponse,
    EmailVerificationRequest,
    GoogleLoginRequest,
)
from app.core.security import hash_password, verify_password, create_access_token
from app.services.email_service import send_html_email

router = APIRouter(prefix="/auth", tags=["auth"])

EMAIL_VERIFY_SECRET = "SAFE_LINK_EMAIL_SECRET"
EMAIL_VERIFY_MAX_AGE_SECONDS = 60 * 60 * 24

serializer = URLSafeTimedSerializer(EMAIL_VERIFY_SECRET)


def validate_password(password: str):
    if len(password) < 8:
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 8 characters long",
        )

    if len(password) > 72:
        raise HTTPException(
            status_code=400,
            detail="Password too long (max 72 characters)",
        )

    if not re.search(r"[A-Za-z]", password):
        raise HTTPException(
            status_code=400,
            detail="Password must include at least one letter",
        )

    if not re.search(r"\d", password):
        raise HTTPException(
            status_code=400,
            detail="Password must include at least one number",
        )


@router.post("/email/send-verification")
def send_verification_email(
    request: EmailVerificationRequest,
    db: Session = Depends(get_db),
):
    existing_user = db.query(User).filter(User.email == request.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")

    token = serializer.dumps(request.email)

    verification = EmailVerification(
        email=request.email,
        token=token,
        is_verified=False,
    )

    db.add(verification)
    db.commit()

    verify_url = f"http://localhost:8001/api/auth/email/verify?token={token}"

    html_body = f"""
    <html>
        <body>
            <h2>SafeLink 이메일 인증</h2>
            <p>아래 버튼을 눌러 이메일 인증을 완료해주세요.</p>

            <a href="{verify_url}"
               style="
                   display:inline-block;
                   padding:12px 24px;
                   background:#2563eb;
                   color:white;
                   text-decoration:none;
                   border-radius:8px;
                   font-weight:bold;
               ">
               이메일 인증하기
            </a>

            <p style="margin-top:16px; color:#666;">
                버튼이 동작하지 않으면 아래 링크를 브라우저에 복사해 주세요.
            </p>
            <p>{verify_url}</p>
        </body>
    </html>
    """

    send_html_email(
        to_email=request.email,
        subject="SafeLink 이메일 인증",
        html_body=html_body,
    )

    return {"message": "Verification email sent"}


@router.get("/email/verify")
def verify_email(
    token: str,
    db: Session = Depends(get_db),
):
    try:
        email = serializer.loads(
            token,
            max_age=EMAIL_VERIFY_MAX_AGE_SECONDS,
        )
    except SignatureExpired:
        raise HTTPException(status_code=400, detail="Verification link expired")
    except BadSignature:
        raise HTTPException(status_code=400, detail="Invalid verification token")

    verification = (
        db.query(EmailVerification)
        .filter(
            EmailVerification.email == email,
            EmailVerification.token == token,
        )
        .order_by(EmailVerification.created_at.desc())
        .first()
    )

    if not verification:
        raise HTTPException(status_code=400, detail="Invalid verification token")

    verification.is_verified = True
    db.commit()

    return RedirectResponse(url="http://localhost:5173/email-verified")


@router.post("/signup", response_model=TokenResponse)
def signup(request: SignupRequest, db: Session = Depends(get_db)):
    validate_password(request.password)

    verification = (
        db.query(EmailVerification)
        .filter(
            EmailVerification.email == request.email,
            EmailVerification.is_verified == True,
        )
        .order_by(EmailVerification.created_at.desc())
        .first()
    )

    if not verification:
        raise HTTPException(
            status_code=400,
            detail="Email verification required",
        )

    existing_user = db.query(User).filter(User.email == request.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(
        email=request.email,
        password_hash=hash_password(request.password),
        name=request.name,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    access_token = create_access_token({
        "sub": str(user.id),
        "email": user.email,
    })

    return TokenResponse(access_token=access_token)


@router.post("/login", response_model=TokenResponse)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    email = form_data.username
    password = form_data.password

    if len(password) > 72:
        raise HTTPException(
            status_code=400,
            detail="Password too long (max 72 characters)",
        )

    user = db.query(User).filter(User.email == email).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )

    if user.is_blocked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Blocked user",
        )

    if user.password_hash == "GOOGLE_OAUTH":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Please login with Google",
        )

    if not verify_password(password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    access_token = create_access_token({
        "sub": str(user.id),
        "email": user.email,
    })

    return TokenResponse(access_token=access_token)


@router.post("/google", response_model=TokenResponse)
def google_login(
    request: GoogleLoginRequest,
    db: Session = Depends(get_db),
):
    try:
        idinfo = id_token.verify_oauth2_token(
            request.id_token,
            google_requests.Request(),
        )

        email = idinfo["email"]
        name = idinfo.get("name", "Google User")

    except Exception:
        raise HTTPException(status_code=400, detail="Invalid Google token")

    user = db.query(User).filter(User.email == email).first()

    if not user:
        user = User(
            email=email,
            password_hash="GOOGLE_OAUTH",
            name=name,
        )

        db.add(user)
        db.commit()
        db.refresh(user)

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )

    if user.is_blocked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Blocked user",
        )

    access_token = create_access_token({
        "sub": str(user.id),
        "email": user.email,
    })

    return TokenResponse(access_token=access_token)