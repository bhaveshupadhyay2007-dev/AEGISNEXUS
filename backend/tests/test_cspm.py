from types import SimpleNamespace

from app.services.cspm.posture_engine import calculate_posture


def test_single_active_asset_with_high_finding():
    assets = [
        SimpleNamespace(id=1, status="active")
    ]

    findings = [
        SimpleNamespace(
            asset_id=1,
            severity="HIGH",
            status="open",
        )
    ]

    result = calculate_posture(assets, findings)

    assert result["inventory"]["total_assets"] == 1
    assert result["security"]["active_findings"] == 1
    assert result["security"]["raw_risk_points"] == 25
    assert result["posture"]["score"] == 75.0


def test_resolved_findings_are_excluded():
    assets = [
        SimpleNamespace(id=1, status="active")
    ]

    findings = [
        SimpleNamespace(
            asset_id=1,
            severity="CRITICAL",
            status="resolved",
        )
    ]

    result = calculate_posture(assets, findings)

    assert result["security"]["active_findings"] == 0
    assert result["posture"]["score"] == 100.0


def test_mixed_severity_calculation():
    assets = [
        SimpleNamespace(id=1, status="active"),
        SimpleNamespace(id=2, status="active"),
    ]

    findings = [
        SimpleNamespace(asset_id=1, severity="CRITICAL", status="open"),
        SimpleNamespace(asset_id=1, severity="HIGH", status="open"),
        SimpleNamespace(asset_id=2, severity="MEDIUM", status="open"),
        SimpleNamespace(asset_id=2, severity="LOW", status="open"),
    ]

    result = calculate_posture(assets, findings)

    assert result["security"]["raw_risk_points"] == 78
    assert result["security"]["active_findings"] == 4
    assert result["posture"]["score"] == 61.0


def test_empty_inventory():
    result = calculate_posture([], [])

    assert result["inventory"]["total_assets"] == 0
    assert result["security"]["maximum_risk_points"] == 0
    assert result["posture"]["score"] == 0.0


def test_posture_score_never_goes_below_zero():
    assets = [
        SimpleNamespace(id=1, status="active")
    ]

    findings = [
        SimpleNamespace(asset_id=1, severity="CRITICAL", status="open"),
        SimpleNamespace(asset_id=1, severity="CRITICAL", status="open"),
        SimpleNamespace(asset_id=1, severity="CRITICAL", status="open"),
    ]

    result = calculate_posture(assets, findings)

    assert result["security"]["raw_risk_points"] == 120
    assert result["posture"]["score"] == 0.0



def test_inactive_asset_findings_do_not_affect_active_posture():
    assets = [
        SimpleNamespace(id=1, status="active"),
        SimpleNamespace(id=2, status="inactive"),
    ]

    findings = [
        SimpleNamespace(
            asset_id=2,
            severity="CRITICAL",
            status="open",
        )
    ]

    result = calculate_posture(assets, findings)

    assert result["inventory"]["active_assets"] == 1
    assert result["security"]["active_findings"] == 0
    assert result["posture"]["score"] == 100.0
