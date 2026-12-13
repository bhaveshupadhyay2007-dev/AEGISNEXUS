from app.services.compliance.engine import CloudComplianceEngine


def test_compliance_pass_control():
    engine = CloudComplianceEngine()

    assets = [{
        "id": 1,
        "status": "active",
        "resource_type": "IAM User",
        "metadata": {
            "security": {
                "mfa_enabled": True,
                "access_key_rotation_overdue": False,
            }
        },
    }]

    result = engine.analyze(assets)

    assert result["summary"]["total_controls"] == 2
    assert result["summary"]["passed_controls"] == 2
    assert result["summary"]["failed_controls"] == 0
    assert result["summary"]["compliance_score"] == 100.0


def test_compliance_fail_control():
    engine = CloudComplianceEngine()

    assets = [{
        "id": 1,
        "status": "active",
        "resource_type": "S3 Bucket",
        "metadata": {
            "security": {
                "public_access": True,
                "encryption_enabled": False,
                "versioning_enabled": False,
            }
        },
    }]

    result = engine.analyze(assets)

    assert result["summary"]["total_controls"] == 3
    assert result["summary"]["failed_controls"] == 3
    assert result["summary"]["passed_controls"] == 0
    assert result["summary"]["compliance_score"] == 0.0


def test_missing_metadata_is_not_assessed():
    engine = CloudComplianceEngine()

    assets = [{
        "id": 1,
        "status": "active",
        "resource_type": "EC2 Instance",
        "metadata": {},
    }]

    result = engine.analyze(assets)

    assert result["summary"]["total_controls"] == 3
    assert result["summary"]["not_assessed_controls"] == 3
    assert result["summary"]["assessed_controls"] == 0
    assert result["summary"]["compliance_score"] == 0.0


def test_inactive_assets_are_ignored():
    engine = CloudComplianceEngine()

    assets = [{
        "id": 1,
        "status": "inactive",
        "resource_type": "IAM User",
        "metadata": {
            "security": {
                "mfa_enabled": False,
                "access_key_rotation_overdue": True,
            }
        },
    }]

    result = engine.analyze(assets)

    assert result["summary"]["active_assets_assessed"] == 0
    assert result["summary"]["total_controls"] == 0
    assert result["controls"] == []


def test_compliance_score_uses_only_assessed_controls():
    engine = CloudComplianceEngine()

    assets = [{
        "id": 1,
        "status": "active",
        "resource_type": "IAM User",
        "metadata": {
            "security": {
                "mfa_enabled": True,
            }
        },
    }]

    result = engine.analyze(assets)

    assert result["summary"]["passed_controls"] == 1
    assert result["summary"]["failed_controls"] == 0
    assert result["summary"]["not_assessed_controls"] == 1
    assert result["summary"]["assessed_controls"] == 1
    assert result["summary"]["compliance_score"] == 100.0
