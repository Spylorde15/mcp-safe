from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.config import settings

_ph = PasswordHasher()
_session_serializer = URLSafeTimedSerializer(settings.SECRET_KEY, salt="mcp-guard-session")
_csrf_serializer = URLSafeTimedSerializer(settings.SECRET_KEY, salt="mcp-guard-csrf")

SESSION_COOKIE_NAME = "mcp_guard_session"
SESSION_MAX_AGE_SECONDS = 60 * 60 * 12  # 12 hours
CSRF_MAX_AGE_SECONDS = 60 * 60 * 2  # 2 hours

# Precomputed dummy hash to prevent timing-based email enumeration on login
_DUMMY_HASH = _ph.hash("dummy-password-for-timing-mitigation")


def hash_password(plain_password: str) -> str:
    return _ph.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def dummy_verify_password() -> None:
    try:
        _ph.verify(_DUMMY_HASH, "not-the-password")
    except VerifyMismatchError:
        pass


def create_session_token(user_id: int) -> str:
    return _session_serializer.dumps({"uid": user_id})


def verify_session_token(token: str) -> int | None:
    try:
        data = _session_serializer.loads(token, max_age=SESSION_MAX_AGE_SECONDS)
        uid = data.get("uid")
        return int(uid) if isinstance(uid, int) else None
    except (BadSignature, SignatureExpired, ValueError, TypeError):
        return None


def create_csrf_token(user_id: int) -> str:
    return _csrf_serializer.dumps({"uid": user_id})


def verify_csrf_token(token: str, expected_user_id: int) -> bool:
    try:
        data = _csrf_serializer.loads(token, max_age=CSRF_MAX_AGE_SECONDS)
        return isinstance(data, dict) and data.get("uid") == expected_user_id
    except (BadSignature, SignatureExpired):
        return False