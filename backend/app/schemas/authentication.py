import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


UserRole = Literal["admin", "security_analyst", "viewer"]


class UserRegister(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value):
        if not isinstance(value, str):
            raise ValueError("A valid email address is required.")

        value = value.strip().lower()

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("A valid email address is required.")

        return value

    @field_validator("password")
    @classmethod
    def validate_password(cls, value):
        if value != value.strip():
            raise ValueError("Password cannot start or end with whitespace.")

        if not any(char.islower() for char in value):
            raise ValueError("Password must contain a lowercase letter.")

        if not any(char.isupper() for char in value):
            raise ValueError("Password must contain an uppercase letter.")

        if not any(char.isdigit() for char in value):
            raise ValueError("Password must contain a number.")

        return value


class UserLogin(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value):
        if not isinstance(value, str):
            raise ValueError("A valid email address is required.")

        value = value.strip().lower()

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("A valid email address is required.")

        return value


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    id: int
    email: str
    role: UserRole
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuthenticatedUserResponse(BaseModel):
    user: UserResponse
    token: TokenResponse
