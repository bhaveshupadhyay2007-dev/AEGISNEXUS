from collections import Counter
from datetime import datetime, timezone


SEVERITY_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 10,
    "LOW": 3,
}

PRIORITY_BASE_SCORES = {
    "CRITICAL": 70,
    "HIGH": 50,
    "MEDIUM": 30,
    "LOW": 15,
}

IGNORED_STATUSES = {
    "resolved",
    "suppressed",
}


def calculate_risk(findings):
    """
    Calculate aggregate security risk from active findings.

    Resolved and suppressed findings are excluded.
    Maximum risk score is capped at 100.
    """

    severity_counts = Counter()
    severity_points = {
        severity: 0
        for severity in SEVERITY_WEIGHTS
    }

    active_findings = 0
    raw_risk_score = 0

    for finding in findings:
        if isinstance(finding, dict):
            severity = finding.get("severity")
            finding_status = finding.get("status", "open")
        else:
            severity = getattr(finding, "severity", None)
            finding_status = getattr(finding, "status", "open")

        severity = str(severity or "").strip().upper()
        finding_status = str(
            finding_status or "open"
        ).strip().lower()

        if finding_status in IGNORED_STATUSES:
            continue

        if severity not in SEVERITY_WEIGHTS:
            continue

        points = SEVERITY_WEIGHTS[severity]

        severity_counts[severity] += 1
        severity_points[severity] += points

        raw_risk_score += points
        active_findings += 1

    final_score = min(raw_risk_score, 100)

    if final_score >= 70:
        risk_level = "CRITICAL"
    elif final_score >= 40:
        risk_level = "HIGH"
    elif final_score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": final_score,
        "raw_risk_score": raw_risk_score,
        "risk_level": risk_level,
        "active_findings": active_findings,
        "severity_breakdown": {
            severity: {
                "count": severity_counts[severity],
                "points": severity_points[severity],
                "weight": weight,
            }
            for severity, weight in SEVERITY_WEIGHTS.items()
        },
        "calculation": (
            "Sum of active finding severity weights, capped at 100."
        ),
    }


def calculate_finding_priority(finding, now=None):
    """
    Calculate an explainable priority score for one finding.

    Severity determines the base score.
    Finding age adds urgency points.
    Resolved and suppressed findings are ignored.
    """

    if isinstance(finding, dict):
        severity = finding.get("severity")
        finding_status = finding.get("status", "open")
        detected_at = finding.get("detected_at")
        remediation = finding.get("remediation", "")
    else:
        severity = getattr(finding, "severity", None)
        finding_status = getattr(finding, "status", "open")
        detected_at = getattr(finding, "detected_at", None)
        remediation = getattr(finding, "remediation", "")

    severity = str(severity or "").strip().upper()
    finding_status = str(
        finding_status or "open"
    ).strip().lower()

    if finding_status in IGNORED_STATUSES:
        return {
            "priority_score": 0,
            "priority": "IGNORED",
            "severity": severity,
            "status": finding_status,
            "age_days": 0,
            "severity_points": 0,
            "age_points": 0,
            "remediation": remediation,
            "calculation": "Finding is resolved or suppressed.",
        }

    if severity not in PRIORITY_BASE_SCORES:
        return {
            "priority_score": 0,
            "priority": "UNCLASSIFIED",
            "severity": severity,
            "status": finding_status,
            "age_days": 0,
            "severity_points": 0,
            "age_points": 0,
            "remediation": remediation,
            "calculation": "Finding severity is not recognized.",
        }

    current_time = now or datetime.now(timezone.utc)

    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    age_days = 0

    if isinstance(detected_at, datetime):
        if detected_at.tzinfo is None:
            detected_at = detected_at.replace(
                tzinfo=timezone.utc
            )

        age_days = max(
            0,
            (current_time - detected_at).days,
        )

    if age_days >= 30:
        age_points = 15
    elif age_days >= 14:
        age_points = 10
    elif age_days >= 7:
        age_points = 5
    else:
        age_points = 0

    severity_points = PRIORITY_BASE_SCORES[severity]

    priority_score = min(
        severity_points + age_points,
        100,
    )

    if priority_score >= 80:
        priority = "P0"
    elif priority_score >= 60:
        priority = "P1"
    elif priority_score >= 35:
        priority = "P2"
    else:
        priority = "P3"

    return {
        "priority_score": priority_score,
        "priority": priority,
        "severity": severity,
        "status": finding_status,
        "age_days": age_days,
        "severity_points": severity_points,
        "age_points": age_points,
        "remediation": remediation,
        "calculation": (
            "Severity base score plus finding-age urgency points, "
            "capped at 100."
        ),
    }
