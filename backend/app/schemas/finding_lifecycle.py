from typing import Literal

from pydantic import BaseModel, Field, field_validator


FindingLifecycleStatus = Literal[
    "open",
    "investigating",
    "resolved",
    "suppressed",
]


class FindingStatusUpdate(BaseModel):
    status: FindingLifecycleStatus

    actor: str = Field(
        default="system",
        min_length=2,
        max_length=100,
    )

    reason: str | None = Field(
        default=None,
        max_length=2000,
    )

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, value):
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("actor", mode="before")
    @classmethod
    def normalize_actor(cls, value):
        if isinstance(value, str):
            value = value.strip()

            if not value:
                raise ValueError("Actor cannot be empty.")

        return value

    @field_validator("reason", mode="before")
    @classmethod
    def normalize_reason(cls, value):
        if isinstance(value, str):
            value = value.strip()

            if not value:
                return None

        return value


class FindingStatusUpdateResponse(BaseModel):
    finding_id: int
    previous_status: str
    new_status: str
    actor: str
    reason: str | None
    message: str
