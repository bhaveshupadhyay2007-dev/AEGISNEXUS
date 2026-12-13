from collections import Counter


SEVERITY_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 10,
    "LOW": 3,
}

IGNORED_STATUSES = {
    "resolved",
    "suppressed",
}


def calculate_posture(assets, findings):
    """
    Calculate an explainable cloud security posture summary.

    Only findings belonging to active assets contribute
    to active posture risk.

    Resolved and suppressed findings are excluded.
    Each active asset has a maximum risk capacity of 100.
    """

    total_assets = len(assets)

    active_assets = 0
    inactive_assets = 0
    unknown_assets = 0

    active_asset_ids = set()

    for asset in assets:
        asset_status = str(
            getattr(asset, "status", "unknown") or "unknown"
        ).strip().lower()

        if asset_status == "active":
            active_assets += 1

            asset_id = getattr(asset, "id", None)

            if asset_id is not None:
                active_asset_ids.add(asset_id)

        elif asset_status == "inactive":
            inactive_assets += 1

        else:
            unknown_assets += 1

    severity_counts = Counter()
    severity_points = Counter()

    assets_with_findings = set()
    active_findings = 0
    raw_risk_points = 0

    for finding in findings:
        finding_status = str(
            getattr(finding, "status", "open") or "open"
        ).strip().lower()

        if finding_status in IGNORED_STATUSES:
            continue

        asset_id = getattr(finding, "asset_id", None)

        if asset_id not in active_asset_ids:
            continue

        severity = str(
            getattr(finding, "severity", "") or ""
        ).strip().upper()

        if severity not in SEVERITY_WEIGHTS:
            continue

        points = SEVERITY_WEIGHTS[severity]

        severity_counts[severity] += 1
        severity_points[severity] += points

        raw_risk_points += points
        active_findings += 1

        assets_with_findings.add(asset_id)

    maximum_risk_points = active_assets * 100

    if maximum_risk_points > 0:
        risk_ratio = min(
            raw_risk_points / maximum_risk_points,
            1.0,
        )

        posture_score = round(
            (1 - risk_ratio) * 100,
            2,
        )
    else:
        posture_score = 0.0

    return {
        "inventory": {
            "total_assets": total_assets,
            "active_assets": active_assets,
            "inactive_assets": inactive_assets,
            "unknown_assets": unknown_assets,
            "assets_with_findings": len(
                assets_with_findings
            ),
        },
        "security": {
            "active_findings": active_findings,
            "raw_risk_points": raw_risk_points,
            "maximum_risk_points": maximum_risk_points,
            "severity_breakdown": {
                severity: {
                    "count": severity_counts[severity],
                    "points": severity_points[severity],
                    "weight": weight,
                }
                for severity, weight in SEVERITY_WEIGHTS.items()
            },
        },
        "posture": {
            "score": posture_score,
            "calculation": (
                "100 - (active risk points / "
                "maximum risk points) * 100"
            ),
        },
    }
