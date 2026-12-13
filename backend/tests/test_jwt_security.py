from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.core.config import Settings, settings


def test_expired_jwt_is_rejected(client):
    now = datetime.now(timezone.utc)

    token = jwt.encode(
        {
            "sub": "1",
            "iat": now - timedelta(hours=2),
            "exp": now - timedelta(hours=1),
            "type": "access",
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_wrong_token_type_is_rejected(client):
    now = datetime.now(timezone.utc)

    token = jwt.encode(
        {
            "sub": "1",
            "iat": now,
            "exp": now + timedelta(minutes=10),
            "type": "refresh",
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_invalid_signature_is_rejected(client):
    now = datetime.now(timezone.utc)

    token = jwt.encode(
        {
            "sub": "1",
            "iat": now,
            "exp": now + timedelta(minutes=10),
            "type": "access",
        },
        "incorrect-test-signing-secret-that-is-not-valid",
        algorithm=settings.JWT_ALGORITHM,
    )

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_production_settings_disable_debug():
    production_settings = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        DEBUG=True,
        JWT_SECRET_KEY="production-test-secret-key-with-more-than-32-characters",
    )

    assert production_settings.DEBUG is False
    assert production_settings.ENVIRONMENT == "production"


def test_production_settings_reject_short_jwt_secret():
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET_KEY="too-short",
        )


def test_production_settings_reject_unsupported_algorithm():
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET_KEY="production-test-secret-key-with-more-than-32-characters",
            JWT_ALGORITHM="HS384",
        )

@pytest.mark.parametrize(
    "claim,value",
    [
        ("sub", "attacker"),
        ("iat", 0),
        ("exp", 9999999999),
        ("type", "refresh"),
    ],
)
def test_access_token_rejects_protected_claim_overrides(claim, value):
    from app.core.security import create_access_token

    with pytest.raises(ValueError, match="protected JWT claims"):
        create_access_token(
            subject="1",
            extra_claims={claim: value},
        )

def test_cors_allows_configured_frontend_origin(client):
    response = client.options(
        "/api/v1/health",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"


def test_cors_rejects_untrusted_origin(client):
    response = client.options(
        "/api/v1/health",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert "access-control-allow-origin" not in response.headers


def test_development_api_documentation_is_available(client):
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/redoc").status_code == 200


def test_cors_does_not_allow_wildcard_origin(client):
    response = client.options(
        "/api/v1/health",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.headers.get("access-control-allow-origin") != "*"
