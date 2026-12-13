from datetime import datetime
from typing import Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)


CloudProvider = Literal["AWS", "AZURE", "GCP"]
AssetStatus = Literal["active", "inactive", "unknown"]


class CloudAssetCreate(BaseModel):
    cloud_provider: CloudProvider

    resource_id: str = Field(min_length=3, max_length=255)
    resource_type: str = Field(min_length=2, max_length=100)
    resource_name: str = Field(min_length=2, max_length=255)
    region: str = Field(min_length=2, max_length=100)

    status: AssetStatus = "active"

    account_id: str | None = Field(default=None, max_length=255)
    owner: str | None = Field(default=None, max_length=255)

    tags: dict[str, str] = Field(default_factory=dict)

    metadata_json: dict = Field(
        default_factory=dict,
        validation_alias="metadata",
        serialization_alias="metadata",
    )

    @field_validator("cloud_provider", mode="before")
    @classmethod
    def normalize_provider(cls, value):
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator(
        "resource_id",
        "resource_type",
        "resource_name",
        "region",
        "account_id",
        "owner",
        mode="before",
    )
    @classmethod
    def normalize_strings(cls, value):
        if isinstance(value, str):
            value = value.strip()

            if not value:
                raise ValueError("Field cannot be empty.")

        return value

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, value):
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("tags", "metadata_json", mode="before")
    @classmethod
    def validate_json_objects(cls, value):
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("Field must be a JSON object.")
        return value


class CloudAssetResponse(BaseModel):
    id: int
    cloud_provider: str
    resource_id: str
    resource_type: str
    resource_name: str
    region: str
    status: str
    account_id: str | None
    owner: str | None
    tags: dict

    metadata_json: dict = Field(
        validation_alias=AliasChoices("metadata_json", "metadata"),
        serialization_alias="metadata",
    )

    discovered_at: datetime
    last_seen_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CloudAssetListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    total_pages: int
    assets: list[CloudAssetResponse]
