import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.core.database import Base, get_db
from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.models.user import User
from app.core.security import create_access_token


TEST_DATABASE_URL = "sqlite://"

test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)

TestingSessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=test_engine,
)


@pytest.fixture
def client():
    Base.metadata.create_all(bind=test_engine)
    db = TestingSessionLocal()

    try:
        asset = CloudAsset(
            cloud_provider="AWS",
            resource_id="test-resource-001",
            resource_type="EC2 Instance",
            resource_name="test-ec2-instance",
            region="ap-south-1",
            status="active",
        )

        db.add(asset)
        db.commit()
        db.refresh(asset)

        finding = SecurityFinding(
            asset_id=asset.id,
            finding_code="TEST-SEC-001",
            title="Test Security Finding",
            description="This is an isolated API testing finding.",
            category="NETWORK_SECURITY",
            severity="HIGH",
            status="open",
            remediation="Restrict access to approved network sources.",
        )

        db.add(finding)
        db.commit()

        test_users = [
            User(
                email="test-admin@example.com",
                hashed_password="test-only-password-hash",
                role="admin",
                is_active=True,
            ),
            User(
                email="test-analyst@example.com",
                hashed_password="test-only-password-hash",
                role="security_analyst",
                is_active=True,
            ),
            User(
                email="test-viewer@example.com",
                hashed_password="test-only-password-hash",
                role="viewer",
                is_active=True,
            ),
        ]

        db.add_all(test_users)
        db.commit()

        for user in test_users:
            db.refresh(user)

        app.state.test_role_tokens = {
            user.role: create_access_token(subject=str(user.id))
            for user in test_users
        }

        def override_get_db():
            yield db

        app.dependency_overrides[get_db] = override_get_db

        admin_token = app.state.test_role_tokens["admin"]

        with TestClient(
            app,
            headers={"Authorization": f"Bearer {admin_token}"},
        ) as test_client:
            yield test_client

    finally:
        app.dependency_overrides.clear()

        if hasattr(app.state, "test_role_tokens"):
            delattr(app.state, "test_role_tokens")

        db.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def role_tokens(client):
    return app.state.test_role_tokens
