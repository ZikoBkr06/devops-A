import uuid
from datetime import datetime, timedelta, timezone

import jwt
from pwdlib import PasswordHash

from core.config import settings

password_hasher: PasswordHash = PasswordHash.recommended()  # argon2


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def check_password(received_password: str, hashed_password: str) -> bool:
    return password_hasher.verify(received_password, hashed_password)


def create_token(data: dict, expires_minutes: int | None = None) -> str:
    """Cree un JWT signe. `jti` (identifiant unique) permet de revoquer le token au logout."""
    now = datetime.now(timezone.utc)  # toujours en UTC : PyJWT interprete les dates comme UTC
    expire = now + timedelta(minutes=expires_minutes or settings.JWT_EXPIRE_MINUTES)
    payload = data.copy()
    payload.update({"iat": now, "exp": expire, "jti": uuid.uuid4().hex})
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def verify_token(token: str) -> dict:
    """Decode et verifie le token. Leve jwt.PyJWTError si invalide ou expire."""
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
