"""Şifre hashleme + JWT üretim/doğrulama (v3 Bölüm 11.2).

- Şifre: bcrypt (`passlib`). Hash'ler DB'de `users.password_hash` alanında.
- Token: JWT (`jose`), HS256, gövde `{sub: user_id, exp: ...}`.
- İmza anahtarı: `.env`'deki `JWT_SECRET_KEY` — boşsa auth'un kendisi
  ayağa kalkmaz (`ensure_jwt_configured` çağır­dığında hata).
"""
from datetime import datetime, timedelta, timezone

import bcrypt
from jose import JWTError, jwt

from app.config import settings

# NOT: `passlib` 1.7.4 + `bcrypt` 4.x arasında bilinen uyumsuzluk var
# (`AttributeError: module 'bcrypt' has no attribute '__about__'`).
# Doğrudan `bcrypt` paketi kullanıyoruz — passlib zaten aktif bakımı bırakıldı.

BCRYPT_MAX_BYTES = 72          # bcrypt algoritma kısıtı — uzun şifreler kırpılır


class JWTNotConfigured(RuntimeError):
    pass


def ensure_jwt_configured() -> None:
    if not settings.jwt_secret_key:
        raise JWTNotConfigured(
            ".env'de JWT_SECRET_KEY tanımlı değil. Üretmek için: "
            "python -c \"import secrets; print(secrets.token_hex(32))\""
        )


def _to_bcrypt_bytes(plain: str) -> bytes:
    return plain.encode("utf-8")[:BCRYPT_MAX_BYTES]


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(_to_bcrypt_bytes(plain), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(_to_bcrypt_bytes(plain), hashed.encode())
    except (ValueError, TypeError):
        return False


def create_access_token(user_id: str, expires_in_seconds: int | None = None) -> tuple[str, int]:
    ensure_jwt_configured()
    seconds = expires_in_seconds if expires_in_seconds is not None \
              else settings.jwt_access_token_expire_minutes * 60
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=seconds)
    payload = {"sub": user_id, "iat": int(now.timestamp()), "exp": int(exp.timestamp())}
    token = jwt.encode(payload, settings.jwt_secret_key,
                       algorithm=settings.jwt_algorithm)
    return token, seconds


def decode_access_token(token: str) -> str:
    """Token'ı doğrular ve `sub` (user_id) döner. Geçersizse `JWTError`."""
    ensure_jwt_configured()
    payload = jwt.decode(token, settings.jwt_secret_key,
                         algorithms=[settings.jwt_algorithm])
    sub = payload.get("sub")
    if not sub:
        raise JWTError("token 'sub' alanı yok")
    return str(sub)
