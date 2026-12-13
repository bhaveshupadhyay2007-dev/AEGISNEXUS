def test_user_registration(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst@example.com",
            "password": "SecurePassword123",
        },
    )

    assert response.status_code == 201

    data = response.json()
    assert data["email"] == "analyst@example.com"
    assert data["role"] == "viewer"
    assert data["is_active"] is True
    assert "hashed_password" not in data


def test_duplicate_registration_rejected(client):
    payload = {
        "email": "duplicate@example.com",
        "password": "SecurePassword123",
    }

    first = client.post("/api/v1/auth/register", json=payload)
    second = client.post("/api/v1/auth/register", json=payload)

    assert first.status_code == 201
    assert second.status_code == 409


def test_login_returns_jwt_token(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "login@example.com",
            "password": "SecurePassword123",
        },
    )

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "login@example.com",
            "password": "SecurePassword123",
        },
    )

    assert response.status_code == 200

    data = response.json()
    assert data["user"]["email"] == "login@example.com"
    assert data["token"]["token_type"] == "bearer"
    assert data["token"]["expires_in"] > 0
    assert len(data["token"]["access_token"]) > 20


def test_login_rejects_wrong_password(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "wrongpass@example.com",
            "password": "SecurePassword123",
        },
    )

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "wrongpass@example.com",
            "password": "IncorrectPassword123",
        },
    )

    assert response.status_code == 401


def test_profile_requires_authentication(client):
    response = client.get("/api/v1/auth/me", headers={"Authorization": ""})

    assert response.status_code == 401


def test_authenticated_user_can_access_profile(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "profile@example.com",
            "password": "SecurePassword123",
        },
    )

    login = client.post(
        "/api/v1/auth/login",
        json={
            "email": "profile@example.com",
            "password": "SecurePassword123",
        },
    )

    token = login.json()["token"]["access_token"]

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["email"] == "profile@example.com"
    assert response.json()["role"] == "viewer"
