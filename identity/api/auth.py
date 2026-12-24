from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.exceptions import RequestValidationError
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import ValidationError

from api.deps import get_auth_service, get_current_user, get_token
from models.user import User
from schemas.user import LoginRequest, MessageResponse, TokenResponse, UserCreate, UserRead
from services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register(data: UserCreate, service: Annotated[AuthService, Depends(get_auth_service)]):
    return service.register(data)


@router.post("/login", response_model=TokenResponse)
def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    service: Annotated[AuthService, Depends(get_auth_service)],
):
    # Format OAuth2 (form-data) : le champ "username" contient l'email
    try:
        data = LoginRequest(email=form.username, password=form.password)
    except ValidationError as e:
        raise RequestValidationError(e.errors())  # -> 422, comme avant
    return service.login(data)


@router.post("/logout", response_model=MessageResponse)
def logout(
    token: Annotated[str, Depends(get_token)],
    service: Annotated[AuthService, Depends(get_auth_service)],
):
    service.logout(token)
    return MessageResponse(message="Deconnexion reussie")


@router.get("/me", response_model=UserRead)
def me(current_user: Annotated[User, Depends(get_current_user)]):
    return current_user
