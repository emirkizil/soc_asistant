"""/api/v1/auth — register + login (v3 Bölüm 11.2).

- `POST /register` — yeni kullanıcı; username unique, min 6-char şifre.
- `POST /login`    — kullanıcı adı + şifre → JWT (Bearer) döner.
  Frontend token'ı localStorage'a yazar, `Authorization: Bearer <t>` header'ıyla
  taşır (chat SSE + approve endpoint'lerine dependency olarak takılı).
"""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError

from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.security.auth import (
    create_access_token,
    hash_password,
    verify_password,
)
from app.storage.db import get_db
from app.storage.models import User

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(req: RegisterRequest, db: AsyncSession = Depends(get_db)):
    user = User(username=req.username, password_hash=hash_password(req.password))
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT,
                            detail=f"Kullanıcı adı zaten alınmış: {req.username}")
    await db.refresh(user)
    return UserOut(id=user.id, username=user.username)


@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, db: AsyncSession = Depends(get_db)):
    stmt = select(User).where(User.username == req.username)
    user = (await db.execute(stmt)).scalar_one_or_none()
    if user is None or not verify_password(req.password, user.password_hash):
        # Aynı mesaj — user enumeration'ı engellemek için
        raise HTTPException(status.HTTP_401_UNAUTHORIZED,
                            detail="Geçersiz kullanıcı adı veya şifre")
    token, expires_in = create_access_token(user.id)
    return TokenResponse(access_token=token, expires_in=expires_in)
