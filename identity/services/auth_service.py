import logging

import jwt

from core.config import settings
from core.security import check_password, create_token, hash_password, verify_token
from core.token_blacklist import TokenBlacklist
from exceptions.auth_exceptions import (
    EmailAlreadyExistsError,
    InactiveUserError,
    InvalidCredentialsError,
    InvalidTokenError,
)
from models.user import User
from repositories.user_repository import UserRepository
from schemas.user import LoginRequest, TokenResponse, UserCreate

logger = logging.getLogger("identity.auth")


class AuthService:
    def __init__(self, users: UserRepository, blacklist: TokenBlacklist):
        self.users = users
        self.blacklist = blacklist

    def register(self, data: UserCreate) -> User:
        if self.users.get_by_email(data.email):
            raise EmailAlreadyExistsError()
        user = self.users.create(
            email=data.email,
            username=data.username,
            hashed_password=hash_password(data.password),
        )
        logger.info("Nouvel utilisateur inscrit: id=%s", user.id)
        return user

    def login(self, data: LoginRequest) -> TokenResponse:
        user = self.users.get_by_email(data.email)
        # Meme message si l'email n'existe pas ou si le mot de passe est faux
        if user is None or not check_password(data.password, user.hashed_password):
            logger.warning("Echec de connexion pour %s", data.email)
            raise InvalidCredentialsError()
        if not user.is_active:
            raise InactiveUserError()

        token = create_token({"sub": str(user.id), "email": user.email})
        logger.info("Connexion reussie: id=%s", user.id)
        return TokenResponse(access_token=token, expires_in=settings.JWT_EXPIRE_MINUTES * 60)

    def decode_valid_token(self, token: str) -> dict:
        """Verifie signature, expiration et revocation du token."""
        try:
            payload = verify_token(token)
        except jwt.PyJWTError:
            raise InvalidTokenError()
        jti = payload.get("jti")
        if not jti or not payload.get("sub") or self.blacklist.is_revoked(jti):
            raise InvalidTokenError()
        return payload

    def get_current_user(self, token: str) -> User:
        payload = self.decode_valid_token(token)
        try:
            user_id = int(payload["sub"])
        except (TypeError, ValueError):
            raise InvalidTokenError()
        user = self.users.get_by_id(user_id)
        if user is None:
            raise InvalidTokenError()
        if not user.is_active:
            raise InactiveUserError()
        return user

    def logout(self, token: str) -> None:
        payload = self.decode_valid_token(token)
        self.blacklist.revoke(payload["jti"], int(payload["exp"]))
        logger.info("Deconnexion: id=%s", payload["sub"])
