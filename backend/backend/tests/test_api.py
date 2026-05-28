from uuid import uuid4
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from app.main import app

client = TestClient(app)


def unique_email() -> str:
    return f"test_{uuid4().hex[:8]}@example.com"


def signup_and_login():
    email = unique_email()
    password = "1234abcd"
    name = "pytest_user"

    signup_response = client.post(
        "/api/auth/signup",
        json={
            "email": email,
            "password": password,
            "name": name,
        },
    )
    assert signup_response.status_code == 200

    login_response = client.post(
        "/api/auth/login",
        data={
            "username": email,
            "password": password,
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    assert login_response.status_code == 200

    token = login_response.json()["access_token"]
    return token


def test_health_check():
    response = client.get("/api/health")
    assert response.status_code == 200


def test_signup():
    response = client.post(
        "/api/auth/signup",
        json={
            "email": unique_email(),
            "password": "1234abcd",
            "name": "test_user",
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"


def test_login():
    email = unique_email()
    password = "1234abcd"

    signup_response = client.post(
        "/api/auth/signup",
        json={
            "email": email,
            "password": password,
            "name": "login_user",
        },
    )
    assert signup_response.status_code == 200

    response = client.post(
        "/api/auth/login",
        data={
            "username": email,
            "password": password,
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"


def test_scan_url_requires_auth():
    response = client.post(
        "/api/scan/url",
        json={"url": "https://www.google.com"},
    )
    assert response.status_code == 401


def test_scan_url_success():
    token = signup_and_login()

    response = client.post(
        "/api/scan/url",
        headers={"Authorization": f"Bearer {token}"},
        json={"url": "https://www.google.com"},
    )

    assert response.status_code == 200
    data = response.json()

    assert "id" in data
    assert data["url"] == "https://www.google.com"
    assert "normalized_url" in data
    assert "prediction_label" in data
    assert "risk_score" in data
    assert "reason" in data
    assert "model_version" in data


def test_history_success():
    token = signup_and_login()

    # 먼저 하나 저장
    scan_response = client.post(
        "/api/scan/url",
        headers={"Authorization": f"Bearer {token}"},
        json={"url": "https://www.naver.com"},
    )
    assert scan_response.status_code == 200

    response = client.get(
        "/api/history",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 1


def test_dashboard_summary_success():
    token = signup_and_login()

    response = client.get(
        "/api/dashboard/summary",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    data = response.json()

    assert "total_scans" in data
    assert "phishing_count" in data
    assert "suspicious_count" in data
    assert "safe_count" in data


def test_scan_url_validation_error():
    token = signup_and_login()

    response = client.post(
        "/api/scan/url",
        headers={"Authorization": f"Bearer {token}"},
        json={},
    )

    assert response.status_code == 422