from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import AdminUser, AnalystUser, AuthenticatedUser
from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.models.remediation_approval import RemediationApproval
from app.models.remediation_approval_audit import RemediationApprovalAudit
from app.services.risk_engine import calculate_finding_priority
from app.services.remediation_engine import RemediationIntelligenceEngine


router = APIRouter(
    prefix="/remediation",
    tags=["Remediation Intelligence"],
)

ACTIVE_STATUSES = ["open", "investigating"]


class ApprovalRequestCreate(BaseModel):
    finding_id: int = Field(gt=0)
    requested_by: str = Field(min_length=2, max_length=100)
    request_reason: str | None = Field(default=None, max_length=2000)


class ApprovalDecisionCreate(BaseModel):
    decision: str
    decided_by: str = Field(min_length=2, max_length=100)
    decision_reason: str | None = Field(default=None, max_length=2000)


def serialize_approval(approval):
    return {
        "id": approval.id,
        "finding_id": approval.finding_id,
        "requested_by": approval.requested_by,
        "request_reason": approval.request_reason,
        "status": approval.status,
        "decided_by": approval.decided_by,
        "decision_reason": approval.decision_reason,
        "requested_at": approval.requested_at,
        "decided_at": approval.decided_at,
    }


def get_finding_and_asset(db: Session, finding_id: int):
    result = (
        db.query(SecurityFinding, CloudAsset)
        .join(
            CloudAsset,
            SecurityFinding.asset_id == CloudAsset.id,
        )
        .filter(SecurityFinding.id == finding_id)
        .first()
    )

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Security finding or associated asset not found.",
        )

    return result


def generate_finding_recommendation(finding, asset):
    priority_info = calculate_finding_priority(finding)

    return RemediationIntelligenceEngine.generate_recommendation(
        finding=finding,
        asset=asset,
        priority_info=priority_info,
    )


@router.get("/overview")
def get_remediation_overview(
    current_user: AuthenticatedUser,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    records = (
        db.query(SecurityFinding, CloudAsset)
        .join(
            CloudAsset,
            SecurityFinding.asset_id == CloudAsset.id,
        )
        .filter(SecurityFinding.status.in_(ACTIVE_STATUSES))
        .all()
    )

    recommendations = [
        generate_finding_recommendation(finding, asset)
        for finding, asset in records
    ]

    recommendations.sort(
        key=lambda item: (
            item.get("priority_score") or 0,
            item.get("estimated_risk_reduction_percent") or 0,
        ),
        reverse=True,
    )

    total_recommendations = len(recommendations)
    returned_recommendations = recommendations[:limit]

    priority_breakdown = {
        priority: sum(
            1
            for item in recommendations
            if item.get("priority") == priority
        )
        for priority in ["P0", "P1", "P2", "P3"]
    }

    return {
        "platform": "AEGISNEXUS",
        "module": RemediationIntelligenceEngine.MODULE,
        "execution_mode": RemediationIntelligenceEngine.EXECUTION_MODE,
        "is_real_cloud_remediation": False,
        "summary": {
            "total_active_findings": total_recommendations,
            "total_recommendations": total_recommendations,
            "returned_recommendations": len(returned_recommendations),
            "priority_breakdown": priority_breakdown,
        },
        "recommendations": returned_recommendations,
        "safety": {
            "cloud_api_called": False,
            "resource_modified": False,
            "real_cloud_changes": False,
        },
        "data_source": "PostgreSQL",
    }


@router.get("/findings/{finding_id}")
def get_finding_remediation(
    finding_id: int,
    current_user: AuthenticatedUser,
    db: Session = Depends(get_db),
):
    finding, asset = get_finding_and_asset(db, finding_id)

    if finding.status not in ACTIVE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Remediation recommendations are available only for active findings.",
        )

    recommendation = generate_finding_recommendation(finding, asset)

    return {
        "platform": "AEGISNEXUS",
        "module": RemediationIntelligenceEngine.MODULE,
        "recommendation": recommendation,
        "data_source": "PostgreSQL",
    }


@router.post("/findings/{finding_id}/dry-run")
def create_remediation_dry_run(
    finding_id: int,
    current_user: AnalystUser,
    db: Session = Depends(get_db),
):
    finding, asset = get_finding_and_asset(db, finding_id)

    if finding.status not in ACTIVE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Dry-run is available only for active findings.",
        )

    recommendation = generate_finding_recommendation(finding, asset)

    dry_run_plan = (
        RemediationIntelligenceEngine.build_dry_run_plan(
            recommendation
        )
    )

    return {
        "platform": "AEGISNEXUS",
        "module": RemediationIntelligenceEngine.MODULE,
        "dry_run": dry_run_plan,
        "data_source": "PostgreSQL",
    }


@router.post("/approvals/", status_code=201)
def create_approval_request(
    payload: ApprovalRequestCreate,
    current_user: AnalystUser,
    db: Session = Depends(get_db),
):
    finding = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.id == payload.finding_id)
        .with_for_update()
        .first()
    )

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail="Security finding not found.",
        )

    if finding.status not in ACTIVE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Approval requests are allowed only for active findings.",
        )

    pending_request = (
        db.query(RemediationApproval)
        .filter(
            RemediationApproval.finding_id == payload.finding_id,
            RemediationApproval.status == "PENDING",
        )
        .first()
    )

    if pending_request is not None:
        raise HTTPException(
            status_code=409,
            detail="A pending approval request already exists for this finding.",
        )

    approval = RemediationApproval(
        finding_id=payload.finding_id,
        requested_by=current_user.email,
        request_reason=payload.request_reason,
        status="PENDING",
    )

    db.add(approval)
    db.flush()

    audit = RemediationApprovalAudit(
        approval_id=approval.id,
        action="REQUESTED",
        actor=current_user.email,
        reason=payload.request_reason,
    )

    db.add(audit)

    try:
        db.commit()
        db.refresh(approval)
    except Exception:
        db.rollback()
        raise

    return {
        "platform": "AEGISNEXUS",
        "approval": serialize_approval(approval),
        "safety": {
            "cloud_execution_enabled": False,
            "resource_modified": False,
        },
        "data_source": "PostgreSQL",
    }


@router.get("/approvals/")
def list_approval_requests(
    current_user: AuthenticatedUser,
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(RemediationApproval)

    if status is not None:
        normalized_status = status.strip().upper()

        if normalized_status not in ["PENDING", "APPROVED", "REJECTED"]:
            raise HTTPException(
                status_code=422,
                detail="Status must be PENDING, APPROVED, or REJECTED.",
            )

        query = query.filter(
            RemediationApproval.status == normalized_status
        )

    total = query.count()

    approvals = (
        query.order_by(RemediationApproval.requested_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "platform": "AEGISNEXUS",
        "total": total,
        "limit": limit,
        "offset": offset,
        "approvals": [
            serialize_approval(item)
            for item in approvals
        ],
        "data_source": "PostgreSQL",
    }


@router.post("/approvals/{approval_id}/decision")
def decide_approval_request(
    approval_id: int,
    payload: ApprovalDecisionCreate,
    current_user: AdminUser,
    db: Session = Depends(get_db),
):
    decision = payload.decision.strip().upper()

    if decision not in ["APPROVED", "REJECTED"]:
        raise HTTPException(
            status_code=422,
            detail="Decision must be APPROVED or REJECTED.",
        )

    approval = (
        db.query(RemediationApproval)
        .filter(RemediationApproval.id == approval_id)
        .with_for_update()
        .first()
    )

    if approval is None:
        raise HTTPException(
            status_code=404,
            detail="Approval request not found.",
        )

    if approval.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="This approval request already has a final decision.",
        )

    approver = current_user.email
    decision_time = datetime.now(timezone.utc)

    approval.status = decision
    approval.decided_by = approver
    approval.decision_reason = payload.decision_reason
    approval.decided_at = decision_time

    audit = RemediationApprovalAudit(
        approval_id=approval.id,
        action=decision,
        actor=approver,
        reason=payload.decision_reason,
    )

    db.add(audit)

    try:
        db.commit()
        db.refresh(approval)
    except Exception:
        db.rollback()
        raise

    return {
        "platform": "AEGISNEXUS",
        "approval": serialize_approval(approval),
        "safety": {
            "approval_recorded": True,
            "cloud_execution_enabled": False,
            "cloud_api_called": False,
            "resource_modified": False,
            "real_cloud_changes": False,
        },
        "data_source": "PostgreSQL",
    }


@router.get("/approvals/{approval_id}/audit")
def get_approval_audit_history(
    approval_id: int,
    current_user: AuthenticatedUser,
    db: Session = Depends(get_db),
):
    approval = (
        db.query(RemediationApproval)
        .filter(RemediationApproval.id == approval_id)
        .first()
    )

    if approval is None:
        raise HTTPException(
            status_code=404,
            detail="Approval request not found.",
        )

    records = (
        db.query(RemediationApprovalAudit)
        .filter(RemediationApprovalAudit.approval_id == approval_id)
        .order_by(RemediationApprovalAudit.created_at.asc())
        .all()
    )

    return {
        "platform": "AEGISNEXUS",
        "approval_id": approval_id,
        "total_records": len(records),
        "audit_history": [
            {
                "id": record.id,
                "action": record.action,
                "actor": record.actor,
                "reason": record.reason,
                "created_at": record.created_at,
            }
            for record in records
        ],
        "data_source": "PostgreSQL",
    }
