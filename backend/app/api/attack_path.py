from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.services.attack_path.engine import AttackPathEngine


router = APIRouter(
    prefix="/attack-path",
    tags=["Cloud Attack Path Analysis"],
)


@router.get("/overview")
def get_attack_path_overview(
    db: Session = Depends(get_db),
):
    """Analyze potential attack paths from existing cloud inventory."""

    assets = db.query(CloudAsset).all()
    findings = db.query(SecurityFinding).all()

    engine = AttackPathEngine()
    result = engine.analyze(assets, findings)

    return {
        "platform": "AEGISNEXUS",
        **result,
        "data_source": "PostgreSQL",
    }
