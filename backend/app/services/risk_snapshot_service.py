from sqlalchemy.orm import Session

from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding
from app.models.risk_snapshot import RiskSnapshot

from app.services.risk_engine import calculate_risk
from app.services.cspm.posture_engine import calculate_posture


class RiskSnapshotService:

    @staticmethod
    def create_snapshot(db: Session) -> RiskSnapshot:
        """Calculate and persist a historical risk and posture snapshot."""

        assets = db.query(CloudAsset).all()
        findings = db.query(SecurityFinding).all()

        posture = calculate_posture(assets, findings)

        active_asset_ids = {
            asset.id
            for asset in assets
            if str(asset.status or "").strip().lower() == "active"
        }

        active_asset_findings = [
            finding
            for finding in findings
            if finding.asset_id in active_asset_ids
        ]

        risk = calculate_risk(active_asset_findings)

        snapshot = RiskSnapshot(
            risk_score=risk["risk_score"],
            posture_score=posture["posture"]["score"],
            risk_level=risk["risk_level"],
            total_assets=posture["inventory"]["total_assets"],
            active_assets=posture["inventory"]["active_assets"],
            total_findings=posture["security"]["active_findings"],
            raw_risk_points=posture["security"]["raw_risk_points"],
            severity_breakdown=posture["security"]["severity_breakdown"],
            data_source="MOCK_POSTGRESQL",
        )

        try:
            db.add(snapshot)
            db.commit()
            db.refresh(snapshot)
            return snapshot

        except Exception:
            db.rollback()
            raise
