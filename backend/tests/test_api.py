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

    test_user = User(
        email="test-admin@example.com",
        hashed_password="test-only-password-hash",
        role="admin",
        is_active=True,
    )
    db.add(test_user)
    db.commit()
    db.refresh(test_user)

    token = create_access_token(subject=str(test_user.id))

    def override_get_db():
        try:
            yield db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(
        app,
        headers={"Authorization": f"Bearer {token}"},
    ) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    db.close()
    Base.metadata.drop_all(bind=test_engine)


def test_health_endpoint(client):
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_asset_risk_endpoint(client):
    response = client.get("/api/v1/risk/assets/1")

    assert response.status_code == 200

    data = response.json()

    assert data["asset"]["cloud_provider"] == "AWS"
    assert data["security_risk"]["risk_score"] == 25
    assert data["security_risk"]["risk_level"] == "MEDIUM"
    assert data["security_risk"]["active_findings"] == 1


def test_missing_asset_returns_404(client):
    response = client.get("/api/v1/risk/assets/99999")

    assert response.status_code == 404
    assert response.json()["detail"] == "Cloud asset not found."


def test_asset_list_endpoint(client):
    response = client.get("/api/v1/assets/")

    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_findings_list_endpoint(client):
    password = "SecureViewer123"

    register_response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "findings-viewer@example.com",
            "password": password,
        },
    )
    assert register_response.status_code == 201

    login_response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "findings-viewer@example.com",
            "password": password,
        },
    )
    assert login_response.status_code == 200

    token = login_response.json()["token"]["access_token"]

    response = client.get(
        "/api/v1/findings/?asset_id=1",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["findings"][0]["severity"] == "HIGH"

def test_posture_overview_endpoint(client):
    response = client.get("/api/v1/posture/overview")

    assert response.status_code == 200

    data = response.json()

    assert data["platform"] == "AEGISNEXUS"
    assert data["module"] == "CSPM"
    assert data["inventory"]["total_assets"] == 1
    assert data["inventory"]["active_assets"] == 1
    assert data["security"]["active_findings"] == 1
    assert data["posture"]["score"] == 75.0
    assert data["cloud_providers"]["AWS"] == 1
    assert data["data_source"] == "PostgreSQL"

# ================= FINDING LIFECYCLE TESTS =================

def test_finding_status_update_creates_audit_record(client):
    response = client.patch(
        "/api/v1/findings/1/status",
        json={
            "status": "investigating",
            "actor": "test_analyst",
            "reason": "Starting automated lifecycle test.",
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["previous_status"] == "open"
    assert data["new_status"] == "investigating"
    assert data["actor"] == "test_analyst"

    audit_response = client.get(
        "/api/v1/findings/1/audit"
    )

    assert audit_response.status_code == 200

    audit_data = audit_response.json()

    assert audit_data["finding_id"] == 1
    assert audit_data["total_records"] == 1

    audit_record = audit_data["audit_history"][0]

    assert audit_record["previous_status"] == "open"
    assert audit_record["new_status"] == "investigating"
    assert audit_record["actor"] == "test_analyst"
    assert audit_record["reason"] == "Starting automated lifecycle test."
    assert audit_record["changed_at"] is not None


def test_invalid_finding_transition_is_rejected(client):
    first_response = client.patch(
        "/api/v1/findings/1/status",
        json={"status": "investigating"},
    )

    assert first_response.status_code == 200

    second_response = client.patch(
        "/api/v1/findings/1/status",
        json={"status": "resolved"},
    )

    assert second_response.status_code == 200

    invalid_response = client.patch(
        "/api/v1/findings/1/status",
        json={"status": "investigating"},
    )

    assert invalid_response.status_code == 409
    assert invalid_response.json()["detail"] == (
        "Invalid status transition: resolved -> investigating."
    )

    audit_response = client.get(
        "/api/v1/findings/1/audit"
    )

    assert audit_response.json()["total_records"] == 2


def test_duplicate_finding_status_update_is_rejected(client):
    first_response = client.patch(
        "/api/v1/findings/1/status",
        json={"status": "investigating"},
    )

    assert first_response.status_code == 200

    duplicate_response = client.patch(
        "/api/v1/findings/1/status",
        json={"status": "investigating"},
    )

    assert duplicate_response.status_code == 409
    assert duplicate_response.json()["detail"] == (
        "Finding already has this status."
    )

    audit_response = client.get(
        "/api/v1/findings/1/audit"
    )

    assert audit_response.json()["total_records"] == 1


def test_missing_finding_lifecycle_returns_404(client):
    response = client.patch(
        "/api/v1/findings/99999/status",
        json={"status": "investigating"},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Security finding not found."




def test_asset_create_supports_inventory_metadata(client):
    payload = {
        "cloud_provider": "AWS",
        "resource_id": "arn:aws:s3:::aegisnexus-inventory-test",
        "resource_type": "S3 Bucket",
        "resource_name": "aegisnexus-inventory-test",
        "region": "ap-south-1",
        "status": "active",
        "account_id": "test-account-001",
        "owner": "security-team",
        "tags": {
            "environment": "test",
            "project": "AEGISNEXUS",
        },
        "metadata": {
            "source": "automated-test",
            "classification": "non-production",
        },
    }

    create_response = client.post(
        "/api/v1/assets/",
        json=payload,
    )

    assert create_response.status_code == 201

    created_asset = create_response.json()

    assert created_asset["account_id"] == "test-account-001"
    assert created_asset["owner"] == "security-team"
    assert created_asset["tags"] == payload["tags"]
    assert created_asset["metadata"] == payload["metadata"]
    assert created_asset["last_seen_at"] is not None

    asset_id = created_asset["id"]

    detail_response = client.get(
        f"/api/v1/assets/{asset_id}"
    )

    assert detail_response.status_code == 200

    retrieved_asset = detail_response.json()

    assert retrieved_asset["metadata"] == payload["metadata"]
    assert retrieved_asset["tags"] == payload["tags"]


# ================= RISK TREND ANALYTICS TESTS =================

def test_create_risk_snapshot_endpoint(client):
    response = client.post("/api/v1/risk/snapshots")

    assert response.status_code == 200

    data = response.json()

    assert data["message"] == "Risk snapshot created successfully."

    snapshot = data["snapshot"]

    assert snapshot["id"] == 1
    assert snapshot["risk_score"] == 25
    assert snapshot["risk_level"] == "MEDIUM"
    assert snapshot["posture_score"] == 75.0
    assert snapshot["total_assets"] == 1
    assert snapshot["active_assets"] == 1
    assert snapshot["total_findings"] == 1
    assert snapshot["raw_risk_points"] == 25
    assert snapshot["data_source"] == "MOCK_POSTGRESQL"
    assert snapshot["snapshot_at"] is not None


def test_get_risk_snapshots_endpoint(client):
    create_response = client.post("/api/v1/risk/snapshots")

    assert create_response.status_code == 200

    response = client.get("/api/v1/risk/snapshots?limit=30")

    assert response.status_code == 200

    data = response.json()

    assert data["total_returned"] == 1
    assert len(data["snapshots"]) == 1
    assert data["snapshots"][0]["id"] == 1
    assert data["snapshots"][0]["risk_score"] == 25
    assert data["snapshots"][0]["posture_score"] == 75.0


def test_risk_trends_endpoint(client):
    first_response = client.post("/api/v1/risk/snapshots")

    assert first_response.status_code == 200

    second_response = client.post("/api/v1/risk/snapshots")

    assert second_response.status_code == 200

    response = client.get("/api/v1/risk/trends?limit=100")

    assert response.status_code == 200

    data = response.json()

    assert data["total_snapshots"] == 2
    assert len(data["trend"]) == 2

    first_snapshot = data["trend"][0]
    second_snapshot = data["trend"][1]

    assert first_snapshot["snapshot_id"] == 1
    assert second_snapshot["snapshot_id"] == 2

    assert first_snapshot["risk_score"] == 25
    assert second_snapshot["risk_score"] == 25

    assert first_snapshot["posture_score"] == 75.0
    assert second_snapshot["posture_score"] == 75.0

    assert data["change"]["risk_score"] == 0
    assert data["change"]["posture_score"] == 0

    assert data["data_source"] == "MOCK_POSTGRESQL"


def test_empty_risk_trends_endpoint(client):
    response = client.get("/api/v1/risk/trends?limit=100")

    assert response.status_code == 200

    data = response.json()

    assert data["total_snapshots"] == 0
    assert data["trend"] == []
    assert data["change"]["risk_score"] == 0
    assert data["change"]["posture_score"] == 0


# ================= ATTACK SURFACE MANAGEMENT TESTS =================

def test_attack_surface_overview_endpoint(client):
    response = client.get(
        "/api/v1/attack-surface/overview"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["platform"] == "AEGISNEXUS"
    assert data["module"] == "ATTACK_SURFACE_MANAGEMENT"
    assert data["analysis_mode"] == "METADATA_BASED"
    assert data["is_real_aws_scan"] is False

    assert data["summary"]["total_active_assets"] == 1
    assert data["summary"]["exposed_assets"] == 0
    assert data["summary"]["unexposed_assets"] == 1
    assert data["summary"]["total_exposures"] == 0

    assert data["data_source"] == "PostgreSQL"


def test_attack_surface_detects_asset_exposures(client):
    payload = {
        "cloud_provider": "AWS",
        "resource_id": "asm-test-ec2-001",
        "resource_type": "EC2 Instance",
        "resource_name": "asm-test-public-server",
        "region": "ap-south-1",
        "status": "active",
        "metadata": {
            "security": {
                "publicly_accessible": True,
                "encrypted_ebs": False,
                "security_group_allows_ssh_from_anywhere": True,
            }
        },
    }

    create_response = client.post(
        "/api/v1/assets/",
        json=payload,
    )

    assert create_response.status_code == 201

    response = client.get(
        "/api/v1/attack-surface/overview"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["summary"]["total_active_assets"] == 2
    assert data["summary"]["exposed_assets"] == 1
    assert data["summary"]["unexposed_assets"] == 1
    assert data["summary"]["total_exposures"] == 3

    exposed_asset = next(
        asset for asset in data["assets"]
        if asset["resource_id"] == "asm-test-ec2-001"
    )

    assert exposed_asset["exposure_count"] == 3
    assert exposed_asset["exposure_score"] == 90
    assert exposed_asset["risk_level"] == "CRITICAL"

    detected_codes = {
        item["finding_code"]
        for item in exposed_asset["exposures"]
    }

    assert detected_codes == {
        "ASM-EC2-001",
        "ASM-EC2-002",
        "ASM-EC2-003",
    }


# ================= CLOUD ATTACK PATH API TESTS =================

def test_attack_path_overview_endpoint(client):
    response = client.get("/api/v1/attack-path/overview")

    assert response.status_code == 200

    data = response.json()

    assert data["platform"] == "AEGISNEXUS"
    assert data["module"] == "CLOUD_ATTACK_PATH_ANALYSIS"
    assert data["analysis_mode"] == "METADATA_AND_FINDING_CORRELATION"
    assert data["is_real_attack_observed"] is False
    assert data["summary"]["total_active_assets"] == 1
    assert data["summary"]["identified_paths"] == 1
    assert data["data_source"] == "PostgreSQL"

    path = data["attack_paths"][0]

    assert path["finding_score"] == 25
    assert path["attack_path_score"] == 25
    assert path["risk_level"] == "MEDIUM"


# ================= CLOUD COMPLIANCE API TESTS =================

def test_compliance_overview_endpoint(client):
    response = client.get("/api/v1/compliance/overview")

    assert response.status_code == 200

    data = response.json()

    assert data["platform"] == "AEGISNEXUS"
    assert data["module"] == "CLOUD_COMPLIANCE_AND_GOVERNANCE"
    assert data["framework"] == "CIS AWS Foundations Benchmark"
    assert data["is_certified"] is False
    assert data["is_real_cloud_assessment"] is False

    summary = data["summary"]

    assert summary["active_assets_assessed"] == 1
    assert summary["total_controls"] == 3
    assert summary["passed_controls"] == 0
    assert summary["failed_controls"] == 0
    assert summary["not_assessed_controls"] == 3
    assert summary["compliance_score"] == 0

    assert len(data["controls"]) == 3

    for control in data["controls"]:
        assert control["status"] == "NOT_ASSESSED"

def test_create_approval_request(client):
    response = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 1,
            "requested_by": "security_analyst",
            "request_reason": "Request approval for controlled remediation.",
        },
    )

    assert response.status_code == 201
    data = response.json()
    assert data["approval"]["status"] == "PENDING"
    assert data["approval"]["finding_id"] == 1
    assert data["approval"]["requested_by"] == "test-admin@example.com"
    assert data["safety"]["cloud_execution_enabled"] is False

    audit = client.get(
        f"/api/v1/remediation/approvals/{data['approval']['id']}/audit"
    )
    assert audit.status_code == 200
    assert audit.json()["total_records"] == 1
    assert audit.json()["audit_history"][0]["action"] == "REQUESTED"


def test_duplicate_pending_approval_request_rejected(client):
    payload = {
        "finding_id": 1,
        "requested_by": "security_analyst",
        "request_reason": "First request.",
    }

    first = client.post("/api/v1/remediation/approvals/", json=payload)
    second = client.post("/api/v1/remediation/approvals/", json=payload)

    assert first.status_code == 201
    assert second.status_code == 409


def test_approve_request_and_record_audit(client):
    created = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 1,
            "requested_by": "security_analyst",
        },
    )
    approval_id = created.json()["approval"]["id"]

    response = client.post(
        f"/api/v1/remediation/approvals/{approval_id}/decision",
        json={
            "decision": "APPROVED",
            "decided_by": "security_lead",
            "decision_reason": "Reviewed and approved.",
        },
    )

    assert response.status_code == 200
    assert response.json()["approval"]["status"] == "APPROVED"
    assert response.json()["safety"]["cloud_execution_enabled"] is False

    audit = client.get(
        f"/api/v1/remediation/approvals/{approval_id}/audit"
    )
    assert audit.status_code == 200
    assert audit.json()["total_records"] == 2
    assert audit.json()["audit_history"][-1]["action"] == "APPROVED"


def test_reject_request_and_record_audit(client):
    created = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 1,
            "requested_by": "security_analyst",
        },
    )
    approval_id = created.json()["approval"]["id"]

    response = client.post(
        f"/api/v1/remediation/approvals/{approval_id}/decision",
        json={
            "decision": "REJECTED",
            "decided_by": "security_lead",
            "decision_reason": "Risk is not acceptable.",
        },
    )

    assert response.status_code == 200
    assert response.json()["approval"]["status"] == "REJECTED"

    audit = client.get(
        f"/api/v1/remediation/approvals/{approval_id}/audit"
    )
    assert audit.status_code == 200
    assert audit.json()["total_records"] == 2
    assert audit.json()["audit_history"][-1]["action"] == "REJECTED"


def test_second_decision_is_rejected(client):
    created = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 1,
            "requested_by": "security_analyst",
        },
    )
    approval_id = created.json()["approval"]["id"]

    first = client.post(
        f"/api/v1/remediation/approvals/{approval_id}/decision",
        json={
            "decision": "APPROVED",
            "decided_by": "security_lead",
        },
    )

    second = client.post(
        f"/api/v1/remediation/approvals/{approval_id}/decision",
        json={
            "decision": "REJECTED",
            "decided_by": "another_lead",
        },
    )

    assert first.status_code == 200
    assert second.status_code == 409


def test_invalid_approval_decision_rejected(client):
    created = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 1,
            "requested_by": "security_analyst",
        },
    )
    approval_id = created.json()["approval"]["id"]

    response = client.post(
        f"/api/v1/remediation/approvals/{approval_id}/decision",
        json={
            "decision": "EXECUTE",
            "decided_by": "security_lead",
        },
    )

    assert response.status_code == 422


def test_missing_finding_approval_returns_404(client):
    response = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 99999,
            "requested_by": "security_analyst",
        },
    )

    assert response.status_code == 404


def test_inactive_finding_approval_rejected(client):
    first_update = client.patch(
        "/api/v1/findings/1/status",
        json={
            "status": "investigating",
            "actor": "security_analyst",
        },
    )
    assert first_update.status_code == 200

    second_update = client.patch(
        "/api/v1/findings/1/status",
        json={
            "status": "resolved",
            "actor": "security_analyst",
        },
    )
    assert second_update.status_code == 200

    response = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 1,
            "requested_by": "security_analyst",
        },
    )

    assert response.status_code == 409
def test_approval_list_status_filter(client):
    created = client.post(
        "/api/v1/remediation/approvals/",
        json={
            "finding_id": 1,
            "requested_by": "security_analyst",
        },
    )
    assert created.status_code == 201

    response = client.get(
        "/api/v1/remediation/approvals/?status=PENDING"
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["approvals"][0]["status"] == "PENDING"


def test_missing_approval_audit_returns_404(client):
    response = client.get(
        "/api/v1/remediation/approvals/99999/audit"
    )

    assert response.status_code == 404
