import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerts import send_critical_alert
from app.database import get_db
from app.diff_engine import canonical_manifest_json, diff_manifests, sha256_hex
from app.models import (
    ApiKey,
    ChangeReview,
    ManifestSnapshot,
    MCPServer,
    Organization,
    ReviewStatus,
    RiskLevel,
    utcnow,
)
from app.services.alerts import send_risk_alert

router = APIRouter(prefix="/ingest", tags=["ingest"])


class IngestManifestRequest(BaseModel):
    server_name: str = Field(min_length=2, max_length=120)
    environment: str = Field(default="production", min_length=2, max_length=40)
    manifest: dict[str, Any]


class IngestManifestResponse(BaseModel):
    status: str
    server_id: int
    snapshot_id: int
    review_id: int | None = None
    risk_level: str | None = None
    diff_summary: dict[str, Any] | None = None


def _authenticate_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> ApiKey:
    if not x_api_key or not x_api_key.startswith("mcpg_"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key.",
        )

    key_hash = sha256_hex(x_api_key)
    api_key = db.scalar(
        select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.is_active.is_(True))
    )
    if api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API key.",
        )

    api_key.last_used_at = utcnow()
    db.commit()
    return api_key


@router.post("/manifest", response_model=IngestManifestResponse)
def ingest_manifest(
    payload: IngestManifestRequest,
    background_tasks: BackgroundTasks,
    api_key: ApiKey = Depends(_authenticate_api_key),
    db: Session = Depends(get_db),
) -> IngestManifestResponse:
    org_id = api_key.organization_id
    server_name = payload.server_name.strip()
    env = payload.environment.strip().lower()

    server = db.scalar(
        select(MCPServer).where(
            MCPServer.organization_id == org_id,
            MCPServer.name == server_name,
            MCPServer.environment == env,
        )
    )
    if server is None:
        server = MCPServer(organization_id=org_id, name=server_name, environment=env)
        db.add(server)
        db.flush()

    canonical = canonical_manifest_json(payload.manifest)
    manifest_hash = sha256_hex(canonical)

    previous_snapshot = db.scalar(
        select(ManifestSnapshot)
        .where(ManifestSnapshot.server_id == server.id)
        .order_by(ManifestSnapshot.created_at.desc(), ManifestSnapshot.id.desc())
        .limit(1)
    )

    if previous_snapshot is not None and previous_snapshot.manifest_sha256 == manifest_hash:
        return IngestManifestResponse(
            status="unchanged",
            server_id=server.id,
            snapshot_id=previous_snapshot.id,
        )

    new_snapshot = ManifestSnapshot(
        server_id=server.id,
        manifest_json=canonical,
        manifest_sha256=manifest_hash,
    )
    db.add(new_snapshot)
    db.flush()

    prev_dict = json.loads(previous_snapshot.manifest_json) if previous_snapshot else None
    diff_summary, risk_level = diff_manifests(prev_dict, payload.manifest)

    review = ChangeReview(
        organization_id=org_id,
        server_id=server.id,
        previous_snapshot_id=previous_snapshot.id if previous_snapshot else None,
        new_snapshot_id=new_snapshot.id,
        diff_summary_json=json.dumps(diff_summary),
        risk_level=risk_level,
        status=ReviewStatus.PENDING,
    )
    db.add(review)
    db.commit()
    db.refresh(review)
    org = db.get(Organization, org_id)
    if org and org.webhook_url and risk_level in {"high", "critical"}:
        background_tasks.add_task(
            send_risk_alert,
            webhook_url=org.webhook_url,
            server_name=payload.server_name,
            risk_level=risk_level,
            review_id=review.id,
            diff_summary=diff_summary,
        )

    if review.risk_level == RiskLevel.CRITICAL:
        org = db.get(Organization, org_id)
        if org and org.webhook_url:
            background_tasks.add_task(
                send_critical_alert,
                webhook_url=org.webhook_url,
                server_name=server.name,
                environment=server.environment,
                review_id=review.id,
                risk_level=review.risk_level,
                diff_summary=diff_summary,
            )
    return IngestManifestResponse(
        status="review_created",
        server_id=server.id,
        snapshot_id=new_snapshot.id,
        review_id=review.id,
        risk_level=review.risk_level,
        diff_summary=diff_summary,
    )