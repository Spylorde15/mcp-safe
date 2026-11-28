import json
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user, require_admin
from app.models import ChangeReview, ReviewStatus, User, utcnow
from app.receipts import compute_receipt_hmac, verify_receipt_hmac

router = APIRouter(prefix="/reviews", tags=["reviews"])


class ReviewPublic(BaseModel):
    id: int
    server_id: int
    previous_snapshot_id: int | None
    new_snapshot_id: int
    risk_level: str
    status: str
    diff_summary: dict[str, Any]
    reviewed_by_user_id: int | None
    reviewed_at: datetime | None
    review_note: str | None
    receipt_hmac: str | None
    created_at: datetime


class DecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=500)


class ReceiptVerificationResponse(BaseModel):
    review_id: int
    status: str
    receipt_valid: bool


def _to_public(review: ChangeReview) -> ReviewPublic:
    return ReviewPublic(
        id=review.id,
        server_id=review.server_id,
        previous_snapshot_id=review.previous_snapshot_id,
        new_snapshot_id=review.new_snapshot_id,
        risk_level=review.risk_level,
        status=review.status,
        diff_summary=json.loads(review.diff_summary_json),
        reviewed_by_user_id=review.reviewed_by_user_id,
        reviewed_at=review.reviewed_at,
        review_note=review.review_note,
        receipt_hmac=review.receipt_hmac,
        created_at=review.created_at,
    )


@router.get("", response_model=list[ReviewPublic])
def list_reviews(
    status_filter: Literal["pending", "approved", "rejected"] | None = Query(
        default=None, alias="status"
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ReviewPublic]:
    stmt = select(ChangeReview).where(
        ChangeReview.organization_id == current_user.organization_id
    )
    if status_filter is not None:
        stmt = stmt.where(ChangeReview.status == status_filter)

    rows = db.scalars(stmt.order_by(ChangeReview.created_at.desc(), ChangeReview.id.desc())).all()
    return [_to_public(row) for row in rows]


@router.get("/{review_id}", response_model=ReviewPublic)
def get_review(
    review_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ReviewPublic:
    review = db.scalar(
        select(ChangeReview).where(
            ChangeReview.id == review_id,
            ChangeReview.organization_id == current_user.organization_id,
        )
    )
    if review is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found.")
    return _to_public(review)


@router.post("/{review_id}/decision", response_model=ReviewPublic)
def decide_review(
    review_id: int,
    payload: DecisionRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ReviewPublic:
    review = db.scalar(
        select(ChangeReview).where(
            ChangeReview.id == review_id,
            ChangeReview.organization_id == admin_user.organization_id,
        )
    )
    if review is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found.")

    if review.status != ReviewStatus.PENDING:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This review has already been decided and is immutable.",
        )

    decided_at = utcnow().replace(microsecond=0)
    clean_note = payload.note.strip() or None

    review.status = (
        ReviewStatus.APPROVED if payload.decision == "approved" else ReviewStatus.REJECTED
    )
    review.reviewed_by_user_id = admin_user.id
    review.reviewed_at = decided_at
    review.review_note = clean_note
    review.receipt_hmac = compute_receipt_hmac(
        review_id=review.id,
        organization_id=review.organization_id,
        server_id=review.server_id,
        new_snapshot_id=review.new_snapshot_id,
        status=review.status,
        reviewed_by_user_id=admin_user.id,
        reviewed_at=decided_at,
        review_note=clean_note,
    )

    db.commit()
    db.refresh(review)
    return _to_public(review)


@router.get("/{review_id}/verify", response_model=ReceiptVerificationResponse)
def verify_review_receipt(
    review_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ReceiptVerificationResponse:
    review = db.scalar(
        select(ChangeReview).where(
            ChangeReview.id == review_id,
            ChangeReview.organization_id == current_user.organization_id,
        )
    )
    if review is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found.")

    if (
        review.receipt_hmac is None
        or review.reviewed_by_user_id is None
        or review.reviewed_at is None
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Review has not been decided yet; no receipt exists.",
        )

    is_valid = verify_receipt_hmac(
        expected_hmac=review.receipt_hmac,
        review_id=review.id,
        organization_id=review.organization_id,
        server_id=review.server_id,
        new_snapshot_id=review.new_snapshot_id,
        status=review.status,
        reviewed_by_user_id=review.reviewed_by_user_id,
        reviewed_at=review.reviewed_at,
        review_note=review.review_note,
    )
    return ReceiptVerificationResponse(
        review_id=review.id,
        status=review.status,
        receipt_valid=is_valid,
    )