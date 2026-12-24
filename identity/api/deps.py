from typing import Annotated

from fastapi import Depends
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from core.db import get_db
from core.token_blacklist import TokenBlacklist, get_token_blacklist
from exceptions.auth_exceptions import InvalidTokenError
from models.user import User
from repositories.user_repository import UserRepository
from services.auth_service import AuthService

# tokenUrl : endpoint que Swagger appelle (form-data username/password) pour obtenir le token
# auto_error=False : on renvoie nous-memes un 401 coherent si le header manque
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)


def get_auth_service(
    db: Annotated[Session, Depends(get_db)],
    blacklist: Annotated[TokenBlacklist, Depends(get_token_blacklist)],
) -> AuthService:
    return AuthService(UserRepository(db), blacklist)


def get_token(token: Annotated[str | None, Depends(oauth2_scheme)]) -> str:
    # OAuth2PasswordBearer renvoie None si le header manque ou si le scheme n'est pas "Bearer"
    if not token:
        raise InvalidTokenError("Token manquant")
    return token


def get_current_user(
    token: Annotated[str, Depends(get_token)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> User:
    return service.get_current_user(token)
