from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import AnalystUser, AuthenticatedUser
from app.models.security_finding import SecurityFinding
from app.models.finding_audit import FindingAudit
from app.schemas.finding_lifecycle import (
    FindingStatusUpdate,
    FindingStatusUpdateResponse,
)
from app.services.finding_lifecycle import update_finding_status


router = APIRouter(
    prefix="/findings",
    tags=["Finding Lifecycle Management"],
)


@router.patch(
    "/{finding_id}/status",
    response_model=FindingStatusUpdateResponse,
)
def change_finding_status(
    finding_id: int,
    update_data: FindingStatusUpdate,
    current_user: AnalystUser,
    db: Session = Depends(get_db),
):
    """Update finding status and create an audit record."""

    finding = db.query(SecurityFinding).filter(
        SecurityFinding.id == finding_id
    ).first()

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security finding not found.",
        )

    return update_finding_status(
        db=db,
        finding=finding,
        update_data=update_data,
    )


@router.get("/{finding_id}/audit")
def get_finding_audit_history(
    finding_id: int,
    current_user: AuthenticatedUser,
    db: Session = Depends(get_db),
):
    """Retrieve chronological status-change history."""

    finding = db.query(SecurityFinding).filter(
        SecurityFinding.id == finding_id
    ).first()

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security finding not found.",
        )

    records = (
        db.query(FindingAudit)
        .filter(FindingAudit.finding_id == finding_id)
        .order_by(FindingAudit.id.asc())
        .all()
    )

    return {
        "finding_id": finding_id,
        "total_records": len(records),
        "audit_history": [
            {
                "id": record.id,
                "previous_status": record.previous_status,
                "new_status": record.new_status,
                "actor": record.actor,
                "reason": record.reason,
                "changed_at": record.changed_at,
            }
            for record in records
        ],
    }
