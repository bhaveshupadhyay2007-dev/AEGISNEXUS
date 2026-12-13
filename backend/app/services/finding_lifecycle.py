from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.security_finding import SecurityFinding
from app.models.finding_audit import FindingAudit
from app.schemas.finding_lifecycle import FindingStatusUpdate


ALLOWED_TRANSITIONS = {
    "open": {"investigating", "suppressed"},
    "investigating": {"open", "resolved", "suppressed"},
    "resolved": {"open"},
    "suppressed": {"open"},
}


def update_finding_status(
    db: Session,
    finding: SecurityFinding,
    update_data: FindingStatusUpdate,
):
    """Validate, update and audit a finding status transition."""

    previous_status = finding.status.strip().lower()
    new_status = update_data.status

    if new_status == previous_status:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Finding already has this status.",
        )

    allowed_statuses = ALLOWED_TRANSITIONS.get(
        previous_status,
        set(),
    )

    if new_status not in allowed_statuses:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Invalid status transition: "
                f"{previous_status} -> {new_status}."
            ),
        )

    audit = FindingAudit(
        finding_id=finding.id,
        previous_status=previous_status,
        new_status=new_status,
        actor=update_data.actor,
        reason=update_data.reason,
    )

    try:
        finding.status = new_status

        db.add(audit)
        db.commit()
        db.refresh(finding)
        db.refresh(audit)

    except Exception:
        db.rollback()
        raise

    return {
        "finding_id": finding.id,
        "previous_status": previous_status,
        "new_status": new_status,
        "actor": audit.actor,
        "reason": audit.reason,
        "message": "Finding status updated and audit record created.",
    }
