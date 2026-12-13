from datetime import datetime, timedelta, timezone

import pytest

from app.services.risk_engine import (
    calculate_risk,
    calculate_finding_priority,
)


def test_high_finding_score():
    result = calculate_risk([
        {"severity": "HIGH", "status": "open"}
    ])

    assert result["risk_score"] == 25
    assert result["raw_risk_score"] == 25
    assert result["risk_level"] == "MEDIUM"
    assert result["active_findings"] == 1


def test_resolved_findings_are_excluded():
    result = calculate_risk([
        {"severity": "CRITICAL", "status": "resolved"}
    ])

    assert result["risk_score"] == 0
    assert result["active_findings"] == 0


def test_suppressed_findings_are_excluded():
    result = calculate_risk([
        {"severity": "HIGH", "status": "suppressed"}
    ])

    assert result["risk_score"] == 0
    assert result["active_findings"] == 0


def test_mixed_severity_calculation():
    result = calculate_risk([
        {"severity": "CRITICAL", "status": "open"},
        {"severity": "HIGH", "status": "open"},
        {"severity": "MEDIUM", "status": "open"},
        {"severity": "LOW", "status": "open"},
    ])

    assert result["risk_score"] == 78
    assert result["risk_level"] == "CRITICAL"
    assert result["active_findings"] == 4


def test_risk_score_is_capped_at_100():
    result = calculate_risk([
        {"severity": "CRITICAL", "status": "open"},
        {"severity": "CRITICAL", "status": "open"},
        {"severity": "CRITICAL", "status": "open"},
    ])

    assert result["raw_risk_score"] == 120
    assert result["risk_score"] == 100


def test_invalid_severity_is_ignored():
    result = calculate_risk([
        {"severity": "UNKNOWN", "status": "open"}
    ])

    assert result["risk_score"] == 0
    assert result["active_findings"] == 0


def test_empty_findings():
    result = calculate_risk([])

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["active_findings"] == 0


def test_dictionary_and_model_like_inputs():
    class Finding:
        severity = "HIGH"
        status = "open"

    result = calculate_risk([Finding()])

    assert result["risk_score"] == 25
    assert result["active_findings"] == 1


def test_critical_finding_gets_p1_priority():
    result = calculate_finding_priority({
        "severity": "CRITICAL",
        "status": "open",
    })

    assert result["priority_score"] == 70
    assert result["priority"] == "P1"


def test_old_critical_finding_gets_p0_priority():
    now = datetime.now(timezone.utc)

    result = calculate_finding_priority(
        {
            "severity": "CRITICAL",
            "status": "open",
            "detected_at": now - timedelta(days=30),
        },
        now=now,
    )

    assert result["priority_score"] == 85
    assert result["priority"] == "P0"
    assert result["age_days"] == 30


def test_high_finding_age_increases_priority():
    now = datetime.now(timezone.utc)

    result = calculate_finding_priority(
        {
            "severity": "HIGH",
            "status": "open",
            "detected_at": now - timedelta(days=14),
        },
        now=now,
    )

    assert result["priority_score"] == 60
    assert result["priority"] == "P1"
    assert result["age_points"] == 10


def test_fresh_medium_finding_gets_p3_priority():
    result = calculate_finding_priority({
        "severity": "MEDIUM",
        "status": "open",
    })

    assert result["priority_score"] == 30
    assert result["priority"] == "P3"


def test_resolved_finding_priority_is_ignored():
    result = calculate_finding_priority({
        "severity": "CRITICAL",
        "status": "resolved",
    })

    assert result["priority_score"] == 0
    assert result["priority"] == "IGNORED"


def test_suppressed_finding_priority_is_ignored():
    result = calculate_finding_priority({
        "severity": "HIGH",
        "status": "suppressed",
    })

    assert result["priority_score"] == 0
    assert result["priority"] == "IGNORED"


def test_unknown_severity_is_unclassified():
    result = calculate_finding_priority({
        "severity": "UNKNOWN",
        "status": "open",
    })

    assert result["priority_score"] == 0
    assert result["priority"] == "UNCLASSIFIED"


def test_priority_score_is_capped_at_100():
    now = datetime.now(timezone.utc)

    result = calculate_finding_priority(
        {
            "severity": "CRITICAL",
            "status": "open",
            "detected_at": now - timedelta(days=60),
        },
        now=now,
    )

    assert result["priority_score"] == 85
    assert result["priority_score"] <= 100


def test_priority_preserves_remediation():
    result = calculate_finding_priority({
        "severity": "HIGH",
        "status": "open",
        "remediation": "Restrict public access.",
    })

    assert result["remediation"] == "Restrict public access."
