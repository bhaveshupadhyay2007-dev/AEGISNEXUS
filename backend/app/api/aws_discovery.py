from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.integrations.aws.assessment import AWSSecurityAssessmentService
from app.integrations.aws.mock_discovery import AWSMockDiscoveryService
from app.integrations.aws.persistence import AWSAssetPersistenceService


router = APIRouter(
    prefix="/aws",
    tags=["AWS Discovery"],
)


@router.get("/discover")
def discover_mock_resources():
    """Discover simulated AWS resources without connecting to AWS."""
    try:
        return AWSMockDiscoveryService().discover_all()
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="AWS mock discovery failed.",
        ) from exc


@router.post("/sync")
def sync_mock_resources(db: Session = Depends(get_db)):
    """Synchronize simulated AWS resources into the asset inventory."""
    try:
        return AWSAssetPersistenceService(db).sync_mock_assets()
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="AWS mock asset synchronization failed.",
        ) from exc


@router.post("/assess")
def assess_mock_resources(db: Session = Depends(get_db)):
    """Run security assessment against simulated AWS inventory."""
    try:
        return AWSSecurityAssessmentService(db).assess()
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="AWS security assessment failed.",
        ) from exc
