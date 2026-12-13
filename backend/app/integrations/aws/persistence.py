from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.cloud_asset import CloudAsset
from app.integrations.aws.mock_discovery import AWSMockDiscoveryService


class AWSAssetPersistenceService:
    """Persists discovered AWS inventory into the cloud assets database."""

    def __init__(self, db: Session):
        self.db = db
        self.discovery_service = AWSMockDiscoveryService()

    def sync_mock_assets(self):
        discovery = self.discovery_service.discover_all()

        created = 0
        updated = 0

        for resource in discovery["resources"]:
            resource_id = resource["resource_id"]

            existing_asset = (
                self.db.query(CloudAsset)
                .filter(CloudAsset.resource_id == resource_id)
                .first()
            )

            metadata = dict(resource.get("metadata", {}))
            metadata["discovery_source"] = "mock"

            if existing_asset:
                existing_asset.resource_name = resource["resource_name"]
                existing_asset.resource_type = resource["resource_type"]
                existing_asset.region = resource["region"]
                existing_asset.status = resource["status"]
                existing_asset.tags = resource.get("tags", {})
                existing_asset.metadata_json = metadata
                existing_asset.last_seen_at = datetime.now(timezone.utc)
                updated += 1

            else:
                asset = CloudAsset(
                    cloud_provider="AWS",
                    resource_id=resource_id,
                    resource_type=resource["resource_type"],
                    resource_name=resource["resource_name"],
                    region=resource["region"],
                    status=resource["status"],
                    tags=resource.get("tags", {}),
                    metadata_json=metadata,
                )

                self.db.add(asset)
                created += 1

        self.db.commit()

        return {
            "cloud_provider": "AWS",
            "discovery_mode": "MOCK",
            "created": created,
            "updated": updated,
            "total_processed": created + updated,
            "message": "Mock AWS asset synchronization completed.",
        }
