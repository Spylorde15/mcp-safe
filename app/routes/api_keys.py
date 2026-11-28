import secrets
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import require_admin
from app.diff_engine import sha256_hex
from app.models import ApiKey, User

router = APIRouter(prefix="/api-keys", tags=["api-keys"])


class CreateApiKeyRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)


class ApiKeyPublic(BaseModel):
    id: int
    name: str
    key_prefix: str
    is_active: bool
    created_at: datetime
    last_used_at: datetime | None


class ApiKeyCreatedResponse(ApiKeyPublic):
    plaintext_key: str  # Shown ONCE on creation, never stored in DB


@router.post("", response_model=ApiKeyCreatedResponse, status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: CreateApiKeyRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ApiKeyCreatedResponse:
    raw_key = f"mcpg_{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:12]
    key_hash = sha256_hex(raw_key)

    api_key = ApiKey(
        organization_id=admin_user.organization_id,
        name=payload.name.strip(),
        key_prefix=key_prefix,
        key_hash=key_hash,
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)

    return ApiKeyCreatedResponse(
        id=api_key.id,
        name=api_key.name,
        key_prefix=api_key.key_prefix,
        is_active=api_key.is_active,
        created_at=api_key.created_at,
        last_used_at=api_key.last_used_at,
        plaintext_key=raw_key,
    )


@router.get("", response_model=list[ApiKeyPublic])
def list_api_keys(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[ApiKeyPublic]:
    rows = db.scalars(
        select(ApiKey)
        .where(ApiKey.organization_id == admin_user.organization_id)
        .order_by(ApiKey.created_at.desc())
    ).all()
    return [
        ApiKeyPublic(
            id=row.id,
            name=row.name,
            key_prefix=row.key_prefix,
            is_active=row.is_active,
            created_at=row.created_at,
            last_used_at=row.last_used_at,
        )
        for row in rows
    ]


@router.delete("/{key_id}")
def revoke_api_key(
    key_id: int,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    api_key = db.scalar(
        select(ApiKey).where(
            ApiKey.id == key_id,
            ApiKey.organization_id == admin_user.organization_id,
        )
    )
    if api_key is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    api_key.is_active = False
    db.commit()
    return {"status": "revoked"}