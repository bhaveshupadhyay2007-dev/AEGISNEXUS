from app.services.remediation_engine import RemediationIntelligenceEngine


def make_finding(code, title, category, severity="HIGH"):
    return {
        "id": 101,
        "asset_id": 10,
        "finding_code": code,
        "title": title,
        "description": title,
        "category": category,
        "severity": severity,
        "status": "open",
        "remediation": "Review and remediate the security issue.",
    }


def make_asset(resource_type, security=None):
    return {
        "id": 10,
        "cloud_provider": "AWS",
        "resource_type": resource_type,
        "resource_name": "test-resource",
        "region": "ap-south-1",
        "metadata_json": {"security": security or {}},
    }


def test_ec2_public_exposure_recommendation():
    finding = make_finding(
        "ASM-EC2-001",
        "Public EC2 exposure",
        "network",
    )
    asset = make_asset("EC2")

    result = RemediationIntelligenceEngine.generate_recommendation(
        finding,
        asset,
    )

    assert result["recommendation"]["title"] == "Restrict public network exposure"
    assert len(result["recommendation"]["steps"]) >= 3
    assert result["recommendation"]["source"] == "MATCHED_REMEDIATION_RULE"


def test_s3_public_access_recommendation():
    finding = make_finding(
        "ASM-S3-001",
        "Public S3 bucket",
        "storage",
        "CRITICAL",
    )
    asset = make_asset("S3")

    result = RemediationIntelligenceEngine.generate_recommendation(
        finding,
        asset,
    )

    assert result["recommendation"]["title"] == "Restrict public S3 bucket access"
    assert result["estimated_risk_reduction_percent"] == 40


def test_iam_mfa_recommendation():
    finding = make_finding(
        "ASM-IAM-001",
        "IAM MFA disabled",
        "identity",
    )
    asset = make_asset("IAM")

    result = RemediationIntelligenceEngine.generate_recommendation(
        finding,
        asset,
    )

    assert result["recommendation"]["title"] == "Enforce multi-factor authentication"
    assert result["estimated_risk_reduction_percent"] == 30


def test_unknown_finding_uses_existing_remediation():
    finding = make_finding(
        "CUSTOM-001",
        "Unknown security issue",
        "custom",
    )
    finding["remediation"] = "Review the affected resource configuration."

    asset = make_asset("EC2")

    result = RemediationIntelligenceEngine.generate_recommendation(
        finding,
        asset,
    )

    assert result["recommendation"]["source"] == "FINDING_REMEDIATION_FALLBACK"
    assert result["recommendation"]["action"] == finding["remediation"]


def test_dry_run_never_modifies_cloud_resources():
    finding = make_finding(
        "ASM-S3-001",
        "Public S3 bucket",
        "storage",
    )
    asset = make_asset("S3")

    recommendation = RemediationIntelligenceEngine.generate_recommendation(
        finding,
        asset,
    )

    plan = RemediationIntelligenceEngine.build_dry_run_plan(
        recommendation
    )

    assert plan["plan_status"] == "SIMULATED"
    assert plan["execution_mode"] == "DRY_RUN_ONLY"
    assert plan["approval"]["required"] is True
    assert plan["approval"]["approved"] is False
    assert plan["safety"]["cloud_api_called"] is False
    assert plan["safety"]["resource_modified"] is False
    assert plan["safety"]["real_cloud_changes"] is False


def test_recommendation_does_not_change_finding_status():
    finding = make_finding(
        "ASM-IAM-001",
        "IAM MFA disabled",
        "identity",
    )
    asset = make_asset("IAM")

    RemediationIntelligenceEngine.generate_recommendation(
        finding,
        asset,
    )

    assert finding["status"] == "open"
