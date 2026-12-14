import os
import secrets
import string
import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request, status
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import (
    create_access_token,
    hash_password,
    password_needs_rehash,
    verify_password,
    create_password_reset_token,
    decode_password_reset_token,
)
from app.dependencies import get_current_user
from app.models.user import User
from app.models.login_security import LoginSecurityState
from app.core.login_protection import (
    ACCOUNT_LOCKOUT_MINUTES,
    MAX_FAILED_LOGIN_ATTEMPTS,
    as_utc,
    failure_delay,
    lockout_deadline,
    login_rate_limiter,
    utc_now,
)
from app.schemas.user import (
    UserCreate,
    UserLogin,
    GoogleLogin,
    ForgotPasswordRequest,
    ResetPasswordRequest,
)

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


def _create_username(email: str, existing_usernames: set[str]) -> str:
    base = email.split("@", 1)[0].lower()
    base = "".join(
        character for character in base
        if character.isalnum() or character == "_"
    )
    base = (base or "google-user")[:42]
    username = base
    suffix = 1

    while username.lower() in existing_usernames:
        username = f"{base[:max(1, 50 - len(str(suffix)) - 1)]}_{suffix}"
        suffix += 1

    return username


def _temporary_password() -> str:
    alphabet = string.ascii_letters + string.digits + string.punctuation
    return "".join(secrets.choice(alphabet) for _ in range(48))


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED
)
async def register(
    user_data: UserCreate,
    db: AsyncSession = Depends(get_db)
):
    normalized_email = user_data.email.lower()
    normalized_username = user_data.username.strip()

    # Check whether username already exists
    result = await db.execute(
        select(User).where(
            func.lower(User.username) == normalized_username.lower()
        )
    )

    existing_user = result.scalar_one_or_none()

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered"
        )

    # Check whether email already exists
    result = await db.execute(
        select(User).where(
            func.lower(User.email) == normalized_email
        )
    )

    existing_email = result.scalar_one_or_none()

    if existing_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )

    # Hash password
    hashed_password = hash_password(
        user_data.password
    )

    # Create user
    new_user = User(
        username=normalized_username,
        email=normalized_email,
        password_hash=hashed_password,
        is_active=True
    )

    db.add(new_user)

    await db.commit()
    await db.refresh(new_user)

    return {
        "message": "User registered successfully",
        "user_id": new_user.id,
        "username": new_user.username,
        "email": new_user.email
    }


@router.post("/login")
async def login(
    user_data: UserLogin,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    rate_limit = await login_rate_limiter.check(
        request.client.host if request.client else "unknown"
    )
    if not rate_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(rate_limit.retry_after)},
        )

    username_clean = user_data.username.strip()

    result = await db.execute(
        select(User).where(
            func.lower(User.username) == username_clean.lower()
        )
    )

    user = result.scalar_one_or_none()

    generic_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid username or password",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not user:
        raise generic_error

    state_result = await db.execute(
        select(LoginSecurityState).where(LoginSecurityState.user_id == user.id)
    )
    security_state = state_result.scalar_one_or_none()
    now = utc_now()
    if security_state and as_utc(security_state.locked_until) and as_utc(security_state.locked_until) > now:
        retry_after = max(1, int((as_utc(security_state.locked_until) - now).total_seconds() + 0.999))
        generic_error.headers["Retry-After"] = str(retry_after)
        raise generic_error

    password_valid = verify_password(
        user_data.password,
        user.password_hash
    )

    if not password_valid:
        if security_state is None:
            security_state = LoginSecurityState(user_id=user.id, failed_attempts=0)
            db.add(security_state)
        security_state.failed_attempts += 1
        await asyncio.sleep(failure_delay(security_state.failed_attempts))
        if security_state.failed_attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
            security_state.locked_until = lockout_deadline()
        await db.commit()
        raise generic_error

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    if security_state:
        security_state.failed_attempts = 0
        security_state.locked_until = None

    rehash_password = password_needs_rehash(user.password_hash)
    if rehash_password:
        user.password_hash = hash_password(user_data.password)

    if security_state or rehash_password:
        await db.commit()

    access_token = create_access_token(
        data={
            "sub": str(user.id),
            "username": user.username
        }
    )

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer"
    }


@router.post("/google")
async def google_login(
    login_data: GoogleLogin,
    db: AsyncSession = Depends(get_db)
):
    google_client_id = os.getenv("GOOGLE_CLIENT_ID")
    if not google_client_id:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Google authentication is not configured"
        )

    try:
        google_user = google_id_token.verify_oauth2_token(
            login_data.id_token,
            google_requests.Request(),
            google_client_id
        )
    except ValueError as e:
        print("GOOGLE TOKEN VERIFICATION ERROR:", str(e))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Google credential"
        )

    email = google_user.get("email", "").lower().strip()
    if not email or not google_user.get("email_verified"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A verified Google email is required"
        )

    result = await db.execute(
        select(User).where(func.lower(User.email) == email)
    )
    user = result.scalar_one_or_none()

    if not user:
        usernames = set(
            (await db.execute(select(User.username))).scalars().all()
        )
        user = User(
            username=_create_username(email, usernames),
            email=email,
            password_hash=hash_password(_temporary_password()),
            is_active=True
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    access_token = create_access_token(
        data={"sub": str(user.id), "username": user.username}
    )

    return {
        "message": "Google login successful",
        "access_token": access_token,
        "token_type": "bearer"
    }


@router.get("/me")
async def get_me(
    current_user: User = Depends(get_current_user)
):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "is_active": current_user.is_active,
    }


@router.post("/forgot-password")
async def forgot_password(
    request: ForgotPasswordRequest,
    db: AsyncSession = Depends(get_db)
):
    normalized_email = request.email.lower()

    result = await db.execute(
        select(User).where(
            func.lower(User.email) == normalized_email
        )
    )
    user = result.scalar_one_or_none()

    if not user:
        return {
            "message": "If the email is registered, a password reset link has been generated."
        }

    reset_token = create_password_reset_token(user.id)

    return {
        "message": "Password reset token generated successfully",
        "reset_token": reset_token
    }


@router.post("/reset-password")
async def reset_password(
    request: ResetPasswordRequest,
    db: AsyncSession = Depends(get_db)
):
    payload = decode_password_reset_token(request.token)
    user_id = payload.get("sub")

    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid reset token"
        )

    try:
        user_id_int = int(user_id)
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid reset token"
        )

    result = await db.execute(
        select(User).where(
            User.id == user_id_int
        )
    )
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    user.password_hash = hash_password(request.new_password)
    await db.commit()

    return {
        "message": "Password reset successful. You can now login with your new password."
    }
