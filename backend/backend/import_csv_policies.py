from pathlib import Path

import pandas as pd

from app.db.database import Base, engine, SessionLocal
from app.models import *  # 모든 모델 import → 전체 테이블 자동 생성 인식
from app.models.url_policy import UrlPolicy
from app.models.user import User
from app.services.policy_service import invalidate_policy_cache
from app.core.security import hash_password

BASE_DIR = Path(__file__).resolve().parents[1]

BLACKLIST_PATH = BASE_DIR / "data" / "blacklist.csv"
WHITELIST_PATH = BASE_DIR / "data" / "whitelist.csv"

ADMIN_EMAIL = "admin@test.com"
ADMIN_PASSWORD = "test1234"


def create_tables():
    Base.metadata.create_all(bind=engine)
    print("[OK] tables created or already exist")


def ensure_admin_user(db):
    admin = db.query(User).filter(User.email == ADMIN_EMAIL).first()

    if admin:
        admin.is_admin = True
        admin.is_active = True
        admin.is_blocked = False

        db.commit()
        db.refresh(admin)
        print("[OK] admin user already exists")
        return admin

    admin = User(
        email=ADMIN_EMAIL,
        password_hash=hash_password(ADMIN_PASSWORD),
        name="admin",
        is_admin=True,
        is_active=True,
        is_blocked=False,
    )

    db.add(admin)
    db.commit()
    db.refresh(admin)

    print("[OK] admin user created")
    return admin


def import_csv(db, path: Path, policy_type: str, admin_id: int):
    if not path.exists():
        print(f"[SKIP] file not found: {path}")
        return

    df = pd.read_csv(path)

    created = 0
    skipped = 0

    for _, row in df.iterrows():
        domain = str(row["domain"]).strip().lower()

        if not domain or domain == "nan":
            skipped += 1
            continue

        if domain.startswith("www."):
            domain = domain[4:]

        exists = (
            db.query(UrlPolicy)
            .filter(
                UrlPolicy.policy_type == policy_type,
                UrlPolicy.match_type == "domain",
                UrlPolicy.pattern == domain,
            )
            .first()
        )

        if exists:
            skipped += 1
            continue

        policy = UrlPolicy(
            policy_type=policy_type,
            match_type="domain",
            pattern=domain,
            description=f"Imported from {path.name}",
            is_active=True,
            created_by=admin_id,
            updated_by=admin_id,
        )

        db.add(policy)
        created += 1

    db.commit()
    print(f"[DONE] {path.name} → created={created}, skipped={skipped}")


def main():
    print("=== Import Start ===")

    create_tables()

    db = SessionLocal()

    try:
        admin = ensure_admin_user(db)

        import_csv(db, BLACKLIST_PATH, "blacklist", admin.id)
        import_csv(db, WHITELIST_PATH, "whitelist", admin.id)

        invalidate_policy_cache()
        print("[OK] cache cleared")

        print("=== Import Finished ===")

    finally:
        db.close()


if __name__ == "__main__":
    main()