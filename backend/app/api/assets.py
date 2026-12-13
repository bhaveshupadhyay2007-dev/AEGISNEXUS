
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.cloud_asset import CloudAsset
from app.schemas.cloud_asset import (
    CloudAssetCreate,
    CloudAssetResponse,
    CloudAssetListResponse,
)


router = APIRouter(
    prefix="/assets",
    tags=["Cloud Asset Management"],
)


@router.post(
    "/",
    response_model=CloudAssetResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_asset(
    asset_data: CloudAssetCreate,
    db: Session = Depends(get_db),
):
    """Register a new cloud asset."""

    asset = CloudAsset(**asset_data.model_dump())
    db.add(asset)

    try:
        db.commit()
        db.refresh(asset)

    except IntegrityError as exc:
        db.rollback()

        if "resource_id" in str(exc.orig):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A cloud asset with this resource ID already exists.",
            )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to register cloud asset.",
        )

    return asset


@router.get(
    "/",
    response_model=CloudAssetListResponse,
)
def list_assets(
    cloud_provider: str | None = Query(
        default=None,
        description="Filter by AWS, AZURE, or GCP",
    ),
    asset_status: str | None = Query(
        default=None,
        alias="status",
        description="Filter by active, inactive, or unknown",
    ),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Retrieve cloud assets with filtering and pagination."""

    query = db.query(CloudAsset)

    if cloud_provider:
        provider = cloud_provider.strip().upper()

        if provider not in ["AWS", "AZURE", "GCP"]:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid cloud provider.",
            )

        query = query.filter(
            CloudAsset.cloud_provider == provider
        )

    if asset_status:
        normalized_status = asset_status.strip().lower()

        if normalized_status not in ["active", "inactive", "unknown"]:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid asset status.",
            )

        query = query.filter(
            CloudAsset.status == normalized_status
        )

    total = query.count()

    assets = (
        query.order_by(CloudAsset.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    serialized_assets = [
        CloudAssetResponse.model_validate(asset).model_dump(mode="json")
        for asset in assets
    ]

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
        "assets": serialized_assets,
    }


@router.get(
    "/{asset_id}",
    response_model=CloudAssetResponse,
)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve a cloud asset by its database ID."""

    asset = db.query(CloudAsset).filter(
        CloudAsset.id == asset_id
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud asset not found",
        )

    return asset
