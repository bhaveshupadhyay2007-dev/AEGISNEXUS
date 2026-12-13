from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import AnalystUser, AuthenticatedUser
from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.schemas.security_finding import (
    SecurityFindingCreate,
    SecurityFindingResponse,
    SecurityFindingListResponse,
)
from app.services.risk_engine import calculate_finding_priority


router = APIRouter(prefix="/findings", tags=["Security Findings"])


@router.post(
    "/",
    response_model=SecurityFindingResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_finding(
    finding_data: SecurityFindingCreate,
    current_user: AnalystUser,
    db: Session = Depends(get_db),
):
    asset = db.query(CloudAsset).filter(
        CloudAsset.id == finding_data.asset_id
    ).first()

    if asset is None:
        raise HTTPException(status_code=404, detail="Cloud asset not found.")

    finding = SecurityFinding(**finding_data.model_dump())
    db.add(finding)

    try:
        db.commit()
        db.refresh(finding)
    except IntegrityError as exc:
        db.rollback()
        if "uq_asset_finding_code" in str(exc.orig):
            raise HTTPException(status_code=409, detail="This finding already exists for this asset.")
        raise HTTPException(status_code=500, detail="Unable to create security finding.")

    return finding


@router.get("/", response_model=SecurityFindingListResponse)
def list_findings(
    current_user: AuthenticatedUser,
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    asset_id: int | None = Query(default=None, ge=1),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityFinding)

    if severity:
        normalized_severity = severity.strip().upper()
        if normalized_severity not in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            raise HTTPException(status_code=422, detail="Invalid finding severity.")
        query = query.filter(SecurityFinding.severity == normalized_severity)

    if finding_status:
        normalized_status = finding_status.strip().lower()
        if normalized_status not in ["open", "investigating", "resolved", "suppressed"]:
            raise HTTPException(status_code=422, detail="Invalid finding status.")
        query = query.filter(SecurityFinding.status == normalized_status)

    if asset_id is not None:
        query = query.filter(SecurityFinding.asset_id == asset_id)

    total = query.count()
    findings = (
        query.order_by(SecurityFinding.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    serialized_findings = [
        SecurityFindingResponse.model_validate(item).model_dump(mode="json")
        for item in findings
    ]

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
        "findings": serialized_findings,
    }


@router.get("/priority")
def get_priority_findings(
    current_user: AuthenticatedUser,
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    findings = (
        db.query(SecurityFinding, CloudAsset)
        .join(CloudAsset, SecurityFinding.asset_id == CloudAsset.id)
        .filter(SecurityFinding.status.in_(["open", "investigating"]))
        .all()
    )

    scored_findings = []
    for finding, asset in findings:
        scored_findings.append({
            "finding": finding,
            "asset": asset,
            "priority_data": calculate_finding_priority(finding),
        })

    scored_findings.sort(
        key=lambda item: (
            -item["priority_data"]["priority_score"],
            item["finding"].detected_at,
            item["finding"].id,
        )
    )

    results = []
    for rank, item in enumerate(scored_findings[:limit], start=1):
        finding = item["finding"]
        asset = item["asset"]
        priority = item["priority_data"]

        results.append({
            "priority_rank": rank,
            "priority_score": priority["priority_score"],
            "priority": priority["priority"],
            "age_days": priority["age_days"],
            "severity_points": priority["severity_points"],
            "age_points": priority["age_points"],
            "finding_id": finding.id,
            "finding_code": finding.finding_code,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity,
            "status": finding.status,
            "category": finding.category,
            "remediation": finding.remediation,
            "detected_at": finding.detected_at,
            "asset": {
                "asset_id": asset.id,
                "resource_name": asset.resource_name,
                "resource_type": asset.resource_type,
                "cloud_provider": asset.cloud_provider,
                "region": asset.region,
                "resource_id": asset.resource_id,
            },
        })

    return {
        "total_active_findings": len(scored_findings),
        "returned": len(results),
        "ranking_method": "Severity base score plus finding-age urgency points.",
        "priority_levels": {
            "P0": "Immediate attention",
            "P1": "Very high priority",
            "P2": "High priority",
            "P3": "Standard priority",
        },
        "findings": results,
    }


@router.get("/{finding_id}", response_model=SecurityFindingResponse)
def get_finding(
    finding_id: int,
    current_user: AuthenticatedUser,
    db: Session = Depends(get_db),
):
    finding = db.query(SecurityFinding).filter(
        SecurityFinding.id == finding_id
    ).first()

    if finding is None:
        raise HTTPException(status_code=404, detail="Security finding not found.")

    return finding
