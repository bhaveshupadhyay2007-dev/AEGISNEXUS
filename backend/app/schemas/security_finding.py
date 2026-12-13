from datetime import datetime
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)


FindingSeverity = Literal[
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
]

FindingStatus = Literal[
    "open",
    "investigating",
    "resolved",
    "suppressed",
]


class SecurityFindingCreate(BaseModel):
    asset_id: int = Field(ge=1)

    finding_code: str = Field(
        min_length=3,
        max_length=100,
    )

    title: str = Field(
        min_length=3,
        max_length=255,
    )

    description: str = Field(min_length=5)

    category: str = Field(
        min_length=2,
        max_length=100,
    )

    severity: FindingSeverity

    status: FindingStatus = "open"

    remediation: str = Field(min_length=5)

    @field_validator(
        "finding_code",
        "title",
        "description",
        "category",
        "remediation",
        mode="before",
    )
    @classmethod
    def normalize_strings(cls, value):
        if isinstance(value, str):
            value = value.strip()

            if not value:
                raise ValueError("Field cannot be empty.")

        return value

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value):
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, value):
        if isinstance(value, str):
            return value.strip().lower()
        return value


class SecurityFindingResponse(BaseModel):
    id: int
    asset_id: int
    finding_code: str
    title: str
    description: str
    category: str
    severity: str
    status: str
    remediation: str
    detected_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityFindingListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    total_pages: int
    findings: list[SecurityFindingResponse]
