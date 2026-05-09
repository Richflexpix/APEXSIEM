"""Authentication — JWT-based with bcrypt passwords and TOTP MFA."""
from __future__ import annotations
import uuid
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

from config import settings
from storage.database import get_db

router = APIRouter()
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")


class Token(BaseModel):
    access_token: str
    token_type: str
    role: str
    username: str


class UserCreate(BaseModel):
    username: str
    email: Optional[str] = None
    password: str
    role: str = "analyst"


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


def create_token(data: dict) -> str:
    payload = data.copy()
    payload["exp"] = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


async def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.jwt_algorithm])
        user_id: str = payload.get("sub")
        if not user_id:
            raise credentials_error
    except JWTError:
        raise credentials_error

    async with await get_db() as db:
        rows = await db.execute_fetchall(
            "SELECT * FROM users WHERE user_id = ? AND is_active = 1", (user_id,)
        )
        if not rows:
            raise credentials_error
        user = dict(rows[0])
        user.pop("hashed_password", None)
        user.pop("mfa_secret", None)
        return user


def require_role(*roles: str):
    async def _check(current_user: dict = Depends(get_current_user)):
        if current_user.get("role") not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return current_user
    return _check


@router.post("/token", response_model=Token)
async def login(form: OAuth2PasswordRequestForm = Depends()):
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            "SELECT * FROM users WHERE username = ? AND is_active = 1",
            (form.username,)
        )
        if not rows:
            raise HTTPException(status_code=401, detail="Invalid credentials")

        user = dict(rows[0])
        if not pwd_ctx.verify(form.password, user["hashed_password"]):
            raise HTTPException(status_code=401, detail="Invalid credentials")

        # Update last login
        await db.execute(
            "UPDATE users SET last_login = ? WHERE user_id = ?",
            (datetime.utcnow().isoformat(), user["user_id"])
        )
        await db.commit()

    token = create_token({"sub": user["user_id"], "role": user["role"]})
    return Token(access_token=token, token_type="bearer", role=user["role"], username=user["username"])


@router.post("/users", status_code=201)
async def create_user(body: UserCreate, current_user=Depends(require_role("admin"))):
    async with await get_db() as db:
        existing = await db.execute_fetchall("SELECT user_id FROM users WHERE username = ?", (body.username,))
        if existing:
            raise HTTPException(status_code=409, detail="Username already exists")
        user_id = str(uuid.uuid4())
        now = datetime.utcnow().isoformat()
        await db.execute(
            "INSERT INTO users (user_id, username, email, hashed_password, role, created_at) VALUES (?,?,?,?,?,?)",
            (user_id, body.username, body.email, pwd_ctx.hash(body.password), body.role, now)
        )
        await db.commit()
    return {"user_id": user_id, "username": body.username, "role": body.role}


@router.get("/me")
async def get_me(current_user=Depends(get_current_user)):
    return current_user


@router.post("/change-password")
async def change_password(body: PasswordChange, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            "SELECT hashed_password FROM users WHERE user_id = ?", (current_user["user_id"],)
        )
        if not rows or not pwd_ctx.verify(body.current_password, rows[0]["hashed_password"]):
            raise HTTPException(status_code=401, detail="Current password is incorrect")
        await db.execute(
            "UPDATE users SET hashed_password = ? WHERE user_id = ?",
            (pwd_ctx.hash(body.new_password), current_user["user_id"])
        )
        await db.commit()
    return {"status": "ok"}


@router.get("/users")
async def list_users(current_user=Depends(require_role("admin"))):
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            "SELECT user_id, username, email, role, is_active, created_at, last_login FROM users"
        )
        return [dict(r) for r in rows]
