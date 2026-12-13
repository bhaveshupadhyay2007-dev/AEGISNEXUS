from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.services.risk_engine import calculate_risk


router = APIRouter(
    prefix="/risk",
    tags=["Security Risk Intelligence"],
)


@router.get("/top-assets")
def get_top_risky_assets(
    limit: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Return active cloud assets ranked by security risk."""

    assets = (
        db.query(CloudAsset)
        .filter(CloudAsset.status == "active")
        .all()
    )

    if not assets:
        return {
            "total_assets": 0,
            "returned": 0,
            "ranking": [],
        }

    asset_ids = [asset.id for asset in assets]

    findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.asset_id.in_(asset_ids))
        .all()
    )

    findings_by_asset = defaultdict(list)

    for finding in findings:
        findings_by_asset[finding.asset_id].append(finding)

    ranking = []

    for asset in assets:
        risk = calculate_risk(
            findings_by_asset[asset.id]
        )

        ranking.append({
            "asset": {
                "id": asset.id,
                "resource_name": asset.resource_name,
                "resource_type": asset.resource_type,
                "cloud_provider": asset.cloud_provider,
                "region": asset.region,
            },
            "security_risk": risk,
        })

    ranking.sort(
        key=lambda item: (
            -item["security_risk"]["risk_score"],
            item["asset"]["id"],
        )
    )

    selected = ranking[:limit]

    for position, item in enumerate(selected, start=1):
        item["rank"] = position

    return {
        "total_assets": len(assets),
        "returned": len(selected),
        "ranking": selected,
    }


@router.get("/assets/{asset_id}")
def get_asset_risk(
    asset_id: int,
    db: Session = Depends(get_db),
):
    """Calculate security risk using persisted findings."""

    asset = db.query(CloudAsset).filter(
        CloudAsset.id == asset_id
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud asset not found.",
        )

    findings = db.query(SecurityFinding).filter(
        SecurityFinding.asset_id == asset_id
    ).all()

    risk = calculate_risk(findings)

    return {
        "asset": {
            "id": asset.id,
            "resource_name": asset.resource_name,
            "resource_type": asset.resource_type,
            "cloud_provider": asset.cloud_provider,
            "region": asset.region,
        },
        "security_risk": risk,
    }
