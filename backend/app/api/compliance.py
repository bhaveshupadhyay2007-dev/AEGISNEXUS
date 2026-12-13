from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.services.compliance.engine import CloudComplianceEngine


router = APIRouter(
    prefix="/compliance",
    tags=["Cloud Compliance and Governance"],
)


@router.get("/overview")
def get_compliance_overview(db: Session = Depends(get_db)):
    assets = db.query(CloudAsset).all()
    findings = db.query(SecurityFinding).all()

    engine = CloudComplianceEngine()
    result = engine.analyze(assets, findings)

    return {
        "platform": "AEGISNEXUS",
        **result,
    }
