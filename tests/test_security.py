from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base, get_db
from app.main import app
from app.models import ChangeReview
from app.rate_limit import rate_limiter


@pytest.fixture()
def db_session_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    db_file = tmp_path / "test_mcp_guard.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=test_engine)
    testing_session_local = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    rate_limiter.reset()
    try:
        yield testing_session_local
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


@pytest.fixture()
def client(db_session_factory: sessionmaker[Session]) -> TestClient:
    return TestClient(app)


def test_security_headers_present(client: TestClient) -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]


def test_unauthenticated_access_blocked(client: TestClient) -> None:
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/admin-check").status_code == 401
    assert client.get("/reviews").status_code == 401


def test_law_09_08_consent_required(client: TestClient) -> None:
    res = client.post(
        "/auth/register",
        json={
            "organization_name": "Acme",
            "email": "no-consent@example.com",
            "password": "StrongPassword123!",
            "consent_accepted": False,
        },
    )
    assert res.status_code == 400


def test_tenant_isolation_and_tamper_detection(
    db_session_factory: sessionmaker[Session],
) -> None:
    org_a = TestClient(app)
    org_b = TestClient(app)

    # Register Org A and Org B
    assert (
        org_a.post(
            "/auth/register",
            json={
                "organization_name": "Org A",
                "email": "a@example.com",
                "password": "StrongPasswordA123!",
                "consent_accepted": True,
            },
        ).status_code
        == 201
    )
    assert (
        org_b.post(
            "/auth/register",
            json={
                "organization_name": "Org B",
                "email": "b@example.com",
                "password": "StrongPasswordB123!",
                "consent_accepted": True,
            },
        ).status_code
        == 201
    )

    # Org A creates an API key and ingests a critical tool
    key_res = org_a.post("/api-keys", json={"name": "ci-key"})
    assert key_res.status_code == 201
    raw_key = key_res.json()["plaintext_key"]

    ingest_res = org_a.post(
        "/ingest/manifest",
        headers={"X-API-Key": raw_key},
        json={
            "server_name": "db-mcp",
            "environment": "production",
            "manifest": {"tools": [{"name": "drop_table", "description": "Drops SQL tables"}]},
        },
    )
    assert ingest_res.status_code == 200
    review_id = ingest_res.json()["review_id"]
    assert ingest_res.json()["risk_level"] == "critical"

    # Org B MUST NOT be able to view or decide Org A's review (IDOR protection)
    assert org_b.get(f"/reviews/{review_id}").status_code == 404
    assert (
        org_b.post(
            f"/reviews/{review_id}/decision",
            json={"decision": "approved", "note": "hacked"},
        ).status_code
        == 404
    )

    # Org A rejects the review and verifies the HMAC receipt
    dec_res = org_a.post(
        f"/reviews/{review_id}/decision",
        json={"decision": "rejected", "note": "Too dangerous"},
    )
    assert dec_res.status_code == 200
    assert org_a.get(f"/reviews/{review_id}/verify").json()["receipt_valid"] is True

    # Simulate direct DB tampering and confirm /verify catches it
    with db_session_factory() as db:
        review = db.get(ChangeReview, review_id)
        assert review is not None
        review.status = "approved"
        db.commit()

    assert org_a.get(f"/reviews/{review_id}/verify").json()["receipt_valid"] is False


def test_login_rate_limiting(client: TestClient) -> None:
    for _ in range(10):
        res = client.post(
            "/auth/login",
            json={"email": "nobody@example.com", "password": "WrongPassword123!"},
        )
        assert res.status_code == 401

    blocked = client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPassword123!"},
    )
    assert blocked.status_code == 429