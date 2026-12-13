from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    APP_NAME: str = "AEGISNEXUS"
    APP_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"

    DATABASE_URL: str = "postgresql+psycopg://postgres:password@localhost:5432/aegisnexus"

    JWT_SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=30, ge=5, le=60)

    CORS_ORIGINS: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ]
    )

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        validate_default=True,
    )

    @model_validator(mode="after")
    def validate_security_settings(self):
        environment = self.ENVIRONMENT.strip().lower()

        if environment not in {"development", "testing", "production"}:
            raise ValueError("ENVIRONMENT must be development, testing, or production.")

        self.ENVIRONMENT = environment

        origins = [origin.strip().rstrip("/") for origin in self.CORS_ORIGINS]

        if any(not origin for origin in origins):
            raise ValueError("CORS_ORIGINS cannot contain empty origins.")

        if len(origins) != len(set(origins)):
            raise ValueError("CORS_ORIGINS cannot contain duplicate origins.")

        if environment == "production":
            self.DEBUG = False

            if len(self.JWT_SECRET_KEY) < 32:
                raise ValueError("Production JWT_SECRET_KEY must be at least 32 characters.")

            if self.JWT_SECRET_KEY.lower() in {
                "secret",
                "changeme",
                "your-secret-key",
                "development-secret",
            }:
                raise ValueError("Production JWT_SECRET_KEY cannot use a placeholder.")

            if self.JWT_ALGORITHM != "HS256":
                raise ValueError("Only HS256 is currently supported.")

            if not origins:
                raise ValueError("Production requires at least one CORS origin.")

            if "*" in origins:
                raise ValueError("Wildcard CORS origins are not allowed in production.")

            for origin in origins:
                if not origin.startswith(("https://", "http://")):
                    raise ValueError("Every CORS origin must use HTTP or HTTPS.")

                if origin.startswith("http://") and not (
                    origin.startswith("http://localhost")
                    or origin.startswith("http://127.0.0.1")
                ):
                    raise ValueError("Production CORS origins must use HTTPS.")

        self.CORS_ORIGINS = origins
        return self


settings = Settings()
