import jwt
import pytest

from core.security import check_password, create_token, hash_password, verify_token


def test_hash_password_is_not_plain_text():
    hashed = hash_password("0234abcd")
    assert hashed != "0234abcd"
    assert check_password("0234abcd", hashed)
    assert not check_password("mauvais", hashed)


def test_token_roundtrip():
    token = create_token({"sub": "1", "email": "a@b.com"})
    payload = verify_token(token)
    assert payload["sub"] == "1"
    assert payload["email"] == "a@b.com"


def test_each_token_has_unique_jti():
    assert verify_token(create_token({"sub": "1"}))["jti"] != verify_token(create_token({"sub": "1"}))["jti"]


def test_expired_token_raises():
    with pytest.raises(jwt.ExpiredSignatureError):
        verify_token(create_token({"sub": "1"}, expires_minutes=-1))
