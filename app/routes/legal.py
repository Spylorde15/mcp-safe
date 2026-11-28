import json
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import ChangeReview, Organization, User
from app.security import (
    SESSION_COOKIE_NAME,
    create_csrf_token,
    verify_csrf_token,
    verify_password,
    verify_session_token,
)

router = APIRouter(tags=["legal"])
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))


def _legal_info() -> dict[str, str]:
    return {
        "entity_name": settings.LEGAL_ENTITY_NAME,
        "ice": settings.LEGAL_ICE,
        "address": settings.LEGAL_ADDRESS,
        "contact_email": settings.LEGAL_CONTACT_EMAIL,
        "cndp_num": settings.CNDP_DECLARATION_NUM,
        "hosting_provider": settings.HOSTING_PROVIDER,
    }


def _get_optional_user(request: Request, db: Session) -> User | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    user_id = verify_session_token(token)
    if user_id is None:
        return None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        return None
    return user


@router.get("/privacy", response_class=HTMLResponse)
def privacy_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user = _get_optional_user(request, db)
    return templates.TemplateResponse(
        request,
        "privacy.html",
        {
            "title": "Privacy Notice — MCP Guard",
            "user": user,
            "csrf_token": create_csrf_token(user.id) if user else "",
            "legal": _legal_info(),
        },
    )


@router.get("/legal", response_class=HTMLResponse)
def legal_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user = _get_optional_user(request, db)
    return templates.TemplateResponse(
        request,
        "legal.html",
        {
            "title": "Legal Notice — MCP Guard",
            "user": user,
            "csrf_token": create_csrf_token(user.id) if user else "",
            "legal": _legal_info(),
        },
    )


@router.get("/account", response_class=HTMLResponse)
def account_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    return templates.TemplateResponse(
        request,
        "account.html",
        {
            "title": "Account & Privacy — MCP Guard",
            "user": user,
            "csrf_token": create_csrf_token(user.id),
        },
    )


@router.get("/account/export")
def export_my_data(request: Request, db: Session = Depends(get_db)) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Login required.")

    org = db.get(Organization, user.organization_id)
    decided_reviews = db.scalars(
        select(ChangeReview).where(ChangeReview.reviewed_by_user_id == user.id)
    ).all()

    export_payload = {
        "law_reference": "Morocco Law 09-08 — Right of Access (Art. 7)",
        "account": {
            "id": user.id,
            "email": user.email,
            "role": user.role,
            "organization_name": org.name if org else None,
            "consent_accepted_at": user.consent_accepted_at.isoformat(),
            "consent_version": user.consent_version,
            "created_at": user.created_at.isoformat(),
        },
        "review_decisions": [
            {
                "review_id": r.id,
                "status": r.status,
                "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
                "review_note": r.review_note,
                "receipt_hmac": r.receipt_hmac,
            }
            for r in decided_reviews
        ],
    }

    return Response(
        content=json.dumps(export_payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="mcp-guard-my-data.json"'},
    )


@router.post("/account/delete", response_class=HTMLResponse)
def delete_my_account(
    request: Request,
    password: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    if not verify_csrf_token(csrf_token, user.id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token.")

    if not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            request,
            "account.html",
            {
                "title": "Account & Privacy — MCP Guard",
                "user": user,
                "csrf_token": create_csrf_token(user.id),
                "error": "Incorrect password. Account was not deleted.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    org_user_count = db.scalar(
        select(func.count(User.id)).where(User.organization_id == user.organization_id)
    )

    if org_user_count == 1:
        org = db.get(Organization, user.organization_id)
        if org is not None:
            db.delete(org)
    else:
        db.delete(user)

    db.commit()

    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return response