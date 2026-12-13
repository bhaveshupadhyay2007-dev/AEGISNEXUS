from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.cloud_asset import CloudAsset
from app.services.attack_surface import AttackSurfaceEngine


router = APIRouter(
    prefix="/attack-surface",
    tags=["Attack Surface Management"],
)


@router.get("/overview")
def get_attack_surface_overview(
    db: Session = Depends(get_db),
):
    """Analyze active cloud inventory for security exposures."""

    assets = db.query(CloudAsset).all()

    analysis = AttackSurfaceEngine.analyze_assets(assets)

    return {
        "platform": "AEGISNEXUS",
        "module": analysis["module"],
        "analysis_mode": analysis["analysis_mode"],
        "is_real_aws_scan": analysis["is_real_aws_scan"],
        "summary": analysis["summary"],
        "assets": analysis["assets"],
        "data_source": "PostgreSQL",
    }
