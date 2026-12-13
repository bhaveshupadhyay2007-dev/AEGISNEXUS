from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.services.cspm.posture_engine import calculate_posture


router = APIRouter(
    prefix="/posture",
    tags=["Cloud Security Posture Management"],
)


@router.get("/overview")
def get_posture_overview(
    db: Session = Depends(get_db),
):
    """Return a live cloud security posture overview."""

    assets = db.query(CloudAsset).all()
    findings = db.query(SecurityFinding).all()

    posture = calculate_posture(assets, findings)

    provider_counts = Counter(
        asset.cloud_provider
        for asset in assets
    )

    return {
        "platform": "AEGISNEXUS",
        "module": "CSPM",
        "inventory": posture["inventory"],
        "security": posture["security"],
        "posture": posture["posture"],
        "cloud_providers": {
            "AWS": provider_counts["AWS"],
            "AZURE": provider_counts["AZURE"],
            "GCP": provider_counts["GCP"],
        },
        "data_source": "PostgreSQL",
    }
