import json
import secrets
from datetime import UTC, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerts import is_safe_webhook_url
from app.config import settings
from app.database import get_db
from app.diff_engine import sha256_hex
from app.models import (
    ApiKey,
    ChangeReview,
    MCPServer,
    Organization,
    OrganizationInvite,
    ReviewStatus,
    User,
    UserRole,
    utcnow,
)
from app.receipts import compute_receipt_hmac
from app.security import (
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE_SECONDS,
    create_csrf_token,
    create_session_token,
    dummy_verify_password,
    hash_password,
    verify_csrf_token,
    verify_password,
    verify_session_token,
)

router = APIRouter(tags=["web"])
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))
FLASH_KEY_COOKIE_NAME = "mcp_guard_flash_key"
FLASH_INVITE_COOKIE_NAME = "mcp_guard_flash_invite"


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


def _set_session_cookie(response: Response, user_id: int) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=create_session_token(user_id),
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=settings.ENV == "production",
        path="/",
    )


def _require_csrf(user: User, csrf_token: str) -> None:
    if not verify_csrf_token(csrf_token, user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired CSRF token. Refresh the page and try again.",
        )

def _build_dashboard_context(
    request: Request,
    user: User,
    db: Session,
    *,
    error: str | None = None,
    message: str | None = None,
    new_plaintext_key: str | None = None,
    new_invite_url: str | None = None,
) -> dict[str, Any]:   
    rows = db.execute(
        select(ChangeReview, MCPServer)
        .join(MCPServer, ChangeReview.server_id == MCPServer.id)
        .where(ChangeReview.organization_id == user.organization_id)
        .order_by(ChangeReview.created_at.desc(), ChangeReview.id.desc())
    ).all()

    reviews = [
        {
            "id": review.id,
            "server_name": server.name,
            "environment": server.environment,
            "risk_level": review.risk_level,
            "status": review.status,
            "diff": json.loads(review.diff_summary_json),
            "review_note": review.review_note,
            "receipt_hmac": review.receipt_hmac,
        }
        for review, server in rows
    ]

    api_keys: list[ApiKey] = []
    if user.role == UserRole.ADMIN:
        api_keys = list(
            db.scalars(
                select(ApiKey)
                .where(ApiKey.organization_id == user.organization_id)
                .order_by(ApiKey.created_at.desc())
            ).all()
        )
    team_members: list[User] = []
    pending_invites: list[OrganizationInvite] = []
    if user.role == UserRole.ADMIN:
        team_members = list(
            db.scalars(
                select(User)
                .where(User.organization_id == user.organization_id)
                .order_by(User.created_at.asc())
            ).all()
        )
        pending_invites = list(
            db.scalars(
                select(OrganizationInvite)
                .where(
                    OrganizationInvite.organization_id == user.organization_id,
                    OrganizationInvite.accepted_at.is_(None),
                )
                .order_by(OrganizationInvite.created_at.desc())
            ).all()
        )
    org = db.get(Organization, user.organization_id)
    pending_count = sum(1 for r in reviews if r["status"] == "pending")
    critical_count = sum(1 for r in reviews if r["risk_level"] == "critical")
    return {
        "team_members": team_members,
        "pending_invites": pending_invites,
        "new_invite_url": new_invite_url,
        "request": request,
        "title": "Dashboard — MCP Guard",
        "user": user,
        "csrf_token": create_csrf_token(user.id),
        "reviews": reviews,
        "api_keys": api_keys,
        "error": error,
        "message": message,
        "new_plaintext_key": new_plaintext_key,
        "webhook_url": org.webhook_url if org else "",
        "base_url": str(request.base_url).rstrip("/"),
        "stats": {
            "total_reviews": len(reviews),
            "pending": pending_count,
            "critical": critical_count,
            "active_keys": sum(1 for k in api_keys if k.is_active),
        },
    }

@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    new_plaintext_key = request.cookies.get(FLASH_KEY_COOKIE_NAME)
    new_invite_url = request.cookies.get(FLASH_INVITE_COOKIE_NAME)
    ctx = _build_dashboard_context(
        request,
        user,
        db,
        new_plaintext_key=new_plaintext_key,
        new_invite_url=new_invite_url,
    )
    ctx["organization"] = db.get(Organization, user.organization_id)
    response = templates.TemplateResponse(request, "dashboard.html", ctx)
    if new_plaintext_key is not None:
        response.delete_cookie(key=FLASH_KEY_COOKIE_NAME, path="/")
    if new_invite_url is not None:
        response.delete_cookie(key=FLASH_INVITE_COOKIE_NAME, path="/")
    return response


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)) -> Response:
    if _get_optional_user(request, db) is not None:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(
        request, "login.html", {"title": "Log In — MCP Guard", "user": None}
    )


@router.post("/web/login", response_class=HTMLResponse)
def web_login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    normalized_email = email.lower().strip()
    user = db.scalar(select(User).where(User.email == normalized_email))

    if user is None:
        dummy_verify_password()
        return templates.TemplateResponse(
            request,
            "login.html",
            {"title": "Log In — MCP Guard", "user": None, "error": "Invalid email or password."},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    if not verify_password(password, user.password_hash) or not user.is_active:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"title": "Log In — MCP Guard", "user": None, "error": "Invalid email or password."},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookie(response, user.id)
    return response


@router.post("/web/register", response_class=HTMLResponse)
def web_register(
    request: Request,
    organization_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    consent_accepted: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> Response:
    if consent_accepted != "true":
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Log In — MCP Guard",
                "user": None,
                "error": "Law 09-08 privacy consent is required.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    if len(password) < 12:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Log In — MCP Guard",
                "user": None,
                "error": "Password must be at least 12 characters.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    normalized_email = email.lower().strip()
    if db.scalar(select(User).where(User.email == normalized_email)) is not None:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Log In — MCP Guard",
                "user": None,
                "error": "An account with this email already exists.",
            },
            status_code=status.HTTP_409_CONFLICT,
        )

    org = Organization(name=organization_name.strip())
    db.add(org)
    db.flush()

    user = User(
        organization_id=org.id,
        email=normalized_email,
        password_hash=hash_password(password),
        role=UserRole.ADMIN,
        consent_accepted_at=utcnow(),
        consent_version="v1.0",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookie(response, user.id)
    return response


@router.post("/web/logout")
def web_logout(
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is not None:
        _require_csrf(user, csrf_token)
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return response


@router.post("/web/reviews/{review_id}/decision")
def web_decide_review(
    review_id: int,
    request: Request,
    decision: str = Form(...),
    note: str = Form(default=""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    _require_csrf(user, csrf_token)

    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required.")
    if decision not in ("approved", "rejected"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid decision.")

    review = db.scalar(
        select(ChangeReview).where(
            ChangeReview.id == review_id,
            ChangeReview.organization_id == user.organization_id,
        )
    )
    if review is None or review.status != ReviewStatus.PENDING:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    decided_at = utcnow().replace(microsecond=0)
    clean_note = note.strip()[:500] or None

    review.status = ReviewStatus.APPROVED if decision == "approved" else ReviewStatus.REJECTED
    review.reviewed_by_user_id = user.id
    review.reviewed_at = decided_at
    review.review_note = clean_note
    review.receipt_hmac = compute_receipt_hmac(
        review_id=review.id,
        organization_id=review.organization_id,
        server_id=review.server_id,
        new_snapshot_id=review.new_snapshot_id,
        status=review.status,
        reviewed_by_user_id=user.id,
        reviewed_at=decided_at,
        review_note=clean_note,
    )
    db.commit()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/web/api-keys")
def web_create_api_key(
    request: Request,
    name: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    _require_csrf(user, csrf_token)

    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required.")

    raw_key = f"mcpg_{secrets.token_urlsafe(32)}"
    api_key = ApiKey(
        organization_id=user.organization_id,
        name=name.strip()[:100],
        key_prefix=raw_key[:12],
        key_hash=sha256_hex(raw_key),
    )
    db.add(api_key)
    db.commit()

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        key=FLASH_KEY_COOKIE_NAME,
        value=raw_key,
        max_age=60,
        httponly=True,
        samesite="lax",
        secure=settings.ENV == "production",
        path="/",
    )
    return response


@router.post("/web/api-keys/{key_id}/revoke")
def web_revoke_api_key(
    key_id: int,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    _require_csrf(user, csrf_token)

    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required.")

    api_key = db.scalar(
        select(ApiKey).where(
            ApiKey.id == key_id,
            ApiKey.organization_id == user.organization_id,
        )
    )
    if api_key is not None:
        api_key.is_active = False
        db.commit()

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
@router.post("/web/settings/webhook", response_class=HTMLResponse)
def web_update_webhook(
    request: Request,
    webhook_url: str = Form(default=""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    _require_csrf(user, csrf_token)

    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required.")

    cleaned = webhook_url.strip()
    if cleaned and not is_safe_webhook_url(cleaned):
        ctx = _build_dashboard_context(
            request,
            user,
            db,
            error="Webhook URL must be a valid public HTTPS URL (e.g. https://hooks.slack.com/...).",
        )
        return templates.TemplateResponse(
            request, "dashboard.html", ctx, status_code=status.HTTP_400_BAD_REQUEST
        )

    org = db.get(Organization, user.organization_id)
    if org is not None:
        org.webhook_url = cleaned or None
        db.commit()

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
@router.post("/web/invites", response_class=HTMLResponse)
def web_create_invite(
    request: Request,
    email: str = Form(...),
    role: str = Form(default=UserRole.MEMBER),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    _require_csrf(user, csrf_token)

    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required.")

    normalized_email = email.lower().strip()
    if role not in (UserRole.MEMBER, UserRole.ADMIN):
        role = UserRole.MEMBER

    if db.scalar(select(User).where(User.email == normalized_email)) is not None:
        ctx = _build_dashboard_context(
            request,
            user,
            db,
            error="A user with this email already exists.",
        )
        return templates.TemplateResponse(
            request, "dashboard.html", ctx, status_code=status.HTTP_409_CONFLICT
        )

    raw_token = secrets.token_urlsafe(32)
    invite = OrganizationInvite(
        organization_id=user.organization_id,
        email=normalized_email,
        role=role,
        token_hash=sha256_hex(raw_token),
        created_by_user_id=user.id,
        expires_at=utcnow() + timedelta(days=7),
    )
    db.add(invite)
    db.commit()

    invite_url = f"{str(request.base_url).rstrip('/')}/invite/{raw_token}"
    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        key=FLASH_INVITE_COOKIE_NAME,
        value=invite_url,
        max_age=60,
        httponly=True,
        samesite="lax",
        secure=settings.ENV == "production",
        path="/",
    )
    return response


@router.post("/web/invites/{invite_id}/revoke")
def web_revoke_invite(
    invite_id: int,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    user = _get_optional_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    _require_csrf(user, csrf_token)

    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required.")

    invite = db.scalar(
        select(OrganizationInvite).where(
            OrganizationInvite.id == invite_id,
            OrganizationInvite.organization_id == user.organization_id,
        )
    )
    if invite is not None:
        db.delete(invite)
        db.commit()

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


def _get_valid_invite(raw_token: str, db: Session) -> OrganizationInvite | None:
    invite = db.scalar(
        select(OrganizationInvite).where(
            OrganizationInvite.token_hash == sha256_hex(raw_token),
            OrganizationInvite.accepted_at.is_(None),
        )
    )
    if invite is None:
        return None
    expires_at = invite.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at < utcnow():
        return None
    return invite


@router.get("/invite/{raw_token}", response_class=HTMLResponse)
def accept_invite_page(
    raw_token: str,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    invite = _get_valid_invite(raw_token, db)
    if invite is None:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Invalid Invite — MCP Guard",
                "user": None,
                "error": "This invite link is invalid or has expired.",
            },
            status_code=status.HTTP_404_NOT_FOUND,
        )

    org = db.get(Organization, invite.organization_id)
    return templates.TemplateResponse(
        request,
        "invite_accept.html",
        {
            "title": "Accept Invite — MCP Guard",
            "user": None,
            "invite": invite,
            "org_name": org.name if org else "Organization",
            "raw_token": raw_token,
        },
    )


@router.post("/invite/{raw_token}", response_class=HTMLResponse)
def accept_invite_submit(
    raw_token: str,
    request: Request,
    password: str = Form(...),
    consent_accepted: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> Response:
    invite = _get_valid_invite(raw_token, db)
    if invite is None:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Invalid Invite — MCP Guard",
                "user": None,
                "error": "This invite link is invalid or has expired.",
            },
            status_code=status.HTTP_404_NOT_FOUND,
        )

    org = db.get(Organization, invite.organization_id)
    if consent_accepted != "true" or len(password) < 12:
        return templates.TemplateResponse(
            request,
            "invite_accept.html",
            {
                "title": "Accept Invite — MCP Guard",
                "user": None,
                "invite": invite,
                "org_name": org.name if org else "Organization",
                "raw_token": raw_token,
                "error": "Password must be at least 12 characters and Law 09-08 consent is required.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    if db.scalar(select(User).where(User.email == invite.email)) is not None:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Log In — MCP Guard",
                "user": None,
                "error": "An account with this email already exists. Please log in.",
            },
            status_code=status.HTTP_409_CONFLICT,
        )

    new_user = User(
        organization_id=invite.organization_id,
        email=invite.email,
        password_hash=hash_password(password),
        role=invite.role,
        consent_accepted_at=utcnow(),
        consent_version="v1.0",
    )
    invite.accepted_at = utcnow()
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookie(response, new_user.id)
    return response
THEME_COOKIE_NAME = "mcp_guard_theme"


@router.post("/web/theme")
def web_toggle_theme(request: Request) -> Response:
    current = request.cookies.get(THEME_COOKIE_NAME, "light")
    next_theme = "light" if current == "dark" else "dark"

    referer = request.headers.get("referer", "/")
    parsed = urlparse(referer)
    redirect_to = parsed.path if parsed.path.startswith("/") and not parsed.path.startswith("//") else "/"

    response = RedirectResponse(url=redirect_to, status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        key=THEME_COOKIE_NAME,
        value=next_theme,
        max_age=60 * 60 * 24 * 365,
        httponly=True,
        samesite="lax",
        secure=settings.ENV == "production",
        path="/",
    )
    return response
@router.post("/settings/webhook")
def update_webhook(
    request: Request,
    webhook_url: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    # Replace this line with the exact user lookup from dashboard() (Step 1):
    user = get_current_user(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=303)

    cleaned = webhook_url.strip()
    if cleaned and not cleaned.startswith(("https://", "http://")):
        raise HTTPException(status_code=400, detail="Webhook URL must start with https://")

    org = db.get(Organization, user.organization_id)
    if org:
        org.webhook_url = cleaned or None
        db.commit()

    return RedirectResponse(url="/", status_code=303)