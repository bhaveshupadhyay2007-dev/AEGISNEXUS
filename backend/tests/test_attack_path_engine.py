from app.services.attack_path.engine import AttackPathEngine


def test_attack_path_uses_maximum_correlated_score():
    engine = AttackPathEngine()

    assets = [{
        "id": 1,
        "status": "active",
        "resource_id": "i-test001",
        "resource_name": "test-server",
        "resource_type": "EC2 Instance",
        "metadata": {
            "security": {
                "publicly_accessible": True,
                "encrypted_ebs": False,
                "security_group_allows_ssh_from_anywhere": True,
            }
        },
    }]

    findings = [{
        "id": 1,
        "asset_id": 1,
        "severity": "CRITICAL",
        "status": "open",
        "finding_code": "TEST-001",
        "title": "Test exposure",
    }]

    result = engine.analyze(assets, findings)

    path = result["attack_paths"][0]

    assert path["exposure_score"] == 90
    assert path["finding_score"] == 40
    assert path["attack_path_score"] == 90
    assert path["risk_level"] == "CRITICAL"


def test_resolved_findings_are_ignored():
    engine = AttackPathEngine()

    assets = [{
        "id": 1,
        "status": "active",
        "resource_type": "EC2 Instance",
        "metadata": {},
    }]

    findings = [{
        "id": 1,
        "asset_id": 1,
        "severity": "CRITICAL",
        "status": "resolved",
    }]

    result = engine.analyze(assets, findings)

    assert result["summary"]["identified_paths"] == 0


def test_inactive_assets_are_ignored():
    engine = AttackPathEngine()

    assets = [{
        "id": 1,
        "status": "inactive",
        "resource_type": "EC2 Instance",
        "metadata": {
            "security": {
                "publicly_accessible": True,
            }
        },
    }]

    result = engine.analyze(assets, [])

    assert result["summary"]["total_active_assets"] == 0
    assert result["summary"]["identified_paths"] == 0


def test_multiple_assets_are_analyzed():
    engine = AttackPathEngine()

    assets = [
        {
            "id": 1,
            "status": "active",
            "resource_type": "EC2 Instance",
            "metadata": {
                "security": {
                    "publicly_accessible": True,
                }
            },
        },
        {
            "id": 2,
            "status": "active",
            "resource_type": "IAM User",
            "metadata": {
                "security": {
                    "mfa_enabled": False,
                }
            },
        },
    ]

    result = engine.analyze(assets, [])

    assert result["summary"]["total_active_assets"] == 2
    assert result["summary"]["identified_paths"] == 2
    assert result["attack_paths"][0]["attack_path_score"] == 25
    assert result["attack_paths"][1]["attack_path_score"] == 25


def test_empty_inventory_returns_empty_paths():
    engine = AttackPathEngine()

    result = engine.analyze([], [])

    assert result["summary"]["total_active_assets"] == 0
    assert result["summary"]["identified_paths"] == 0
    assert result["attack_paths"] == []
    assert result["is_real_attack_observed"] is False
