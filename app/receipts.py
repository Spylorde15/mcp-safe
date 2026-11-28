import hashlib
import hmac
import json
from datetime import UTC, datetime

from app.config import settings


def _normalize_utc_timestamp(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.replace(microsecond=0).isoformat()


def compute_receipt_hmac(
    *,
    review_id: int,
    organization_id: int,
    server_id: int,
    new_snapshot_id: int,
    status: str,
    reviewed_by_user_id: int,
    reviewed_at: datetime,
    review_note: str | None,
) -> str:
    payload = {
        "review_id": review_id,
        "organization_id": organization_id,
        "server_id": server_id,
        "new_snapshot_id": new_snapshot_id,
        "status": status,
        "reviewed_by_user_id": reviewed_by_user_id,
        "reviewed_at": _normalize_utc_timestamp(reviewed_at),
        "review_note": (review_note or "").strip(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()


def verify_receipt_hmac(
    *,
    expected_hmac: str,
    review_id: int,
    organization_id: int,
    server_id: int,
    new_snapshot_id: int,
    status: str,
    reviewed_by_user_id: int,
    reviewed_at: datetime,
    review_note: str | None,
) -> bool:
    recomputed = compute_receipt_hmac(
        review_id=review_id,
        organization_id=organization_id,
        server_id=server_id,
        new_snapshot_id=new_snapshot_id,
        status=status,
        reviewed_by_user_id=reviewed_by_user_id,
        reviewed_at=reviewed_at,
        review_note=review_note,
    )
    return hmac.compare_digest(expected_hmac, recomputed)