from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.risk_snapshot import RiskSnapshot
from app.services.risk_snapshot_service import RiskSnapshotService


router = APIRouter(
    prefix="/risk",
    tags=["Risk Trend Analytics"],
)


def serialize_snapshot(snapshot: RiskSnapshot) -> dict:
    return {
        "id": snapshot.id,
        "risk_score": snapshot.risk_score,
        "risk_level": snapshot.risk_level,
        "posture_score": snapshot.posture_score,
        "total_assets": snapshot.total_assets,
        "active_assets": snapshot.active_assets,
        "total_findings": snapshot.total_findings,
        "raw_risk_points": snapshot.raw_risk_points,
        "severity_breakdown": snapshot.severity_breakdown,
        "data_source": snapshot.data_source,
        "snapshot_at": snapshot.snapshot_at.isoformat(),
    }


@router.post("/snapshots")
def create_risk_snapshot(
    db: Session = Depends(get_db),
):
    """Create and persist a new risk and posture snapshot."""

    snapshot = RiskSnapshotService.create_snapshot(db)

    return {
        "message": "Risk snapshot created successfully.",
        "snapshot": serialize_snapshot(snapshot),
    }


@router.get("/snapshots")
def get_risk_snapshots(
    limit: int = Query(default=30, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """Return recent historical risk snapshots."""

    snapshots = (
        db.query(RiskSnapshot)
        .order_by(RiskSnapshot.snapshot_at.desc())
        .limit(limit)
        .all()
    )

    return {
        "total_returned": len(snapshots),
        "snapshots": [
            serialize_snapshot(snapshot)
            for snapshot in snapshots
        ],
    }


@router.get("/trends")
def get_risk_trends(
    limit: int = Query(default=100, ge=2, le=1000),
    db: Session = Depends(get_db),
):
    """Return chronological risk and posture trend points."""

    recent_snapshots = (
        db.query(RiskSnapshot)
        .order_by(RiskSnapshot.snapshot_at.desc())
        .limit(limit)
        .all()
    )

    snapshots = list(reversed(recent_snapshots))

    if not snapshots:
        return {
            "total_snapshots": 0,
            "trend": [],
            "change": {
                "risk_score": 0,
                "posture_score": 0,
            },
        }

    first = snapshots[0]
    latest = snapshots[-1]

    return {
        "total_snapshots": len(snapshots),
        "trend": [
            {
                "snapshot_id": snapshot.id,
                "snapshot_at": snapshot.snapshot_at.isoformat(),
                "risk_score": snapshot.risk_score,
                "risk_level": snapshot.risk_level,
                "posture_score": snapshot.posture_score,
                "active_assets": snapshot.active_assets,
                "total_findings": snapshot.total_findings,
            }
            for snapshot in snapshots
        ],
        "change": {
            "risk_score": round(
                latest.risk_score - first.risk_score, 2
            ),
            "posture_score": round(
                latest.posture_score - first.posture_score, 2
            ),
        },
        "data_source": "MOCK_POSTGRESQL",
    }
