import jwt

from core.config import settings
from core.security import create_token
from tests.conftest import USER


# ---------- REGISTER ----------

def test_register_success(client):
    response = client.post("/auth/register", json=USER)
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == USER["email"]
    assert body["username"] == USER["username"]
    assert body["is_active"] is True
    assert "id" in body
    # le mot de passe ne doit jamais etre renvoye
    assert "password" not in body
    assert "hashed_password" not in body


def test_register_duplicate_email(client, registered_user):
    response = client.post("/auth/register", json=USER)
    assert response.status_code == 409


def test_register_email_is_case_insensitive(client, registered_user):
    response = client.post("/auth/register", json={**USER, "email": "TEST@Example.com"})
    assert response.status_code == 409


def test_register_invalid_email(client):
    response = client.post("/auth/register", json={**USER, "email": "pas-un-email"})
    assert response.status_code == 422


def test_register_password_too_short(client):
    response = client.post("/auth/register", json={**USER, "password": "123"})
    assert response.status_code == 422


def test_register_missing_fields(client):
    response = client.post("/auth/register", json={"email": USER["email"]})
    assert response.status_code == 422


# ---------- LOGIN ----------

def test_login_success(client, registered_user):
    response = client.post(
        "/auth/login", data={"username": USER["email"], "password": USER["password"]}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == settings.JWT_EXPIRE_MINUTES * 60
    payload = jwt.decode(body["access_token"], settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    assert payload["email"] == USER["email"]
    assert {"sub", "exp", "iat", "jti"} <= payload.keys()


def test_login_wrong_password(client, registered_user):
    response = client.post("/auth/login", data={"username": USER["email"], "password": "mauvais!!"})
    assert response.status_code == 401


def test_login_unknown_email(client):
    response = client.post("/auth/login", data={"username": "inconnu@example.com", "password": "x"})
    assert response.status_code == 401


# ---------- CURRENT USER (/auth/me) ----------

def test_me_success(client, auth_headers):
    response = client.get("/auth/me", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["email"] == USER["email"]
    assert body["username"] == USER["username"]


def test_me_without_token(client):
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_me_with_invalid_token(client):
    response = client.get("/auth/me", headers={"Authorization": "Bearer nimportequoi"})
    assert response.status_code == 401


def test_me_with_expired_token(client, registered_user):
    expired = create_token({"sub": "1", "email": USER["email"]}, expires_minutes=-1)
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert response.status_code == 401


def test_me_with_token_signed_by_another_key(client, registered_user):
    forged = jwt.encode({"sub": "1", "jti": "x", "exp": 9999999999}, "une-autre-cle-secrete-de-plus-de-32-octets!", algorithm="HS256")
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401


def test_me_user_no_longer_exists(client):
    token = create_token({"sub": "999", "email": "ghost@example.com"})
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


# ---------- LOGOUT ----------

def test_logout_success(client, auth_headers):
    response = client.post("/auth/logout", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["message"]


def test_token_revoked_after_logout(client, auth_headers):
    client.post("/auth/logout", headers=auth_headers)
    # le token ne doit plus fonctionner
    assert client.get("/auth/me", headers=auth_headers).status_code == 401
    assert client.post("/auth/logout", headers=auth_headers).status_code == 401


def test_logout_without_token(client):
    response = client.post("/auth/logout")
    assert response.status_code == 401


def test_login_again_after_logout(client, auth_headers):
    client.post("/auth/logout", headers=auth_headers)
    response = client.post(
        "/auth/login", data={"username": USER["email"], "password": USER["password"]}
    )
    assert response.status_code == 200
    new_headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
    assert client.get("/auth/me", headers=new_headers).status_code == 200


# ---------- SCENARIO COMPLET ----------

def test_full_flow(client):
    assert client.post("/auth/register", json=USER).status_code == 201
    login = client.post("/auth/login", data={"username": USER["email"], "password": USER["password"]})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/auth/me", headers=headers).json()["email"] == USER["email"]
    assert client.post("/auth/logout", headers=headers).status_code == 200
    assert client.get("/auth/me", headers=headers).status_code == 401
