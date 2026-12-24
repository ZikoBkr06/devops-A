from fastapi import Request, status
from fastapi.responses import JSONResponse


class AuthError(Exception):
    status_code: int = status.HTTP_400_BAD_REQUEST
    detail: str = "Erreur d'authentification"
    headers: dict[str, str] | None = None

    def __init__(self, detail: str | None = None):
        if detail:
            self.detail = detail
        super().__init__(self.detail)


class EmailAlreadyExistsError(AuthError):
    status_code = status.HTTP_409_CONFLICT
    detail = "Cet email est deja utilise"


class InvalidCredentialsError(AuthError):
    status_code = status.HTTP_401_UNAUTHORIZED
    detail = "Email ou mot de passe incorrect"
    headers = {"WWW-Authenticate": "Bearer"}


class InvalidTokenError(AuthError):
    status_code = status.HTTP_401_UNAUTHORIZED
    detail = "Token invalide ou expire"
    headers = {"WWW-Authenticate": "Bearer"}


class InactiveUserError(AuthError):
    status_code = status.HTTP_403_FORBIDDEN
    detail = "Compte desactive"


async def auth_error_handler(request: Request, exc: AuthError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)
