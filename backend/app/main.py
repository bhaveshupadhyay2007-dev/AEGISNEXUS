from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.api.assets import router as assets_router
from app.api.findings import router as findings_router
from app.api.risk import router as risk_router
from app.api.risk_analytics import router as risk_analytics_router
from app.api.posture import router as posture_router
from app.api.finding_lifecycle import router as lifecycle_router
from app.api.aws_discovery import router as aws_discovery_router
from app.api.attack_surface import router as attack_surface_router
from app.api.attack_path import router as attack_path_router
from app.api.compliance import router as compliance_router
from app.api.remediation import router as remediation_router
from app.api.authentication import router as authentication_router


is_development = settings.ENVIRONMENT in {"development", "testing"}

app = FastAPI(
    title=settings.APP_NAME,
    description="Next-Generation Cloud Security and Autonomous Defense Platform",
    version=settings.APP_VERSION,
    docs_url="/docs" if is_development else None,
    redoc_url="/redoc" if is_development else None,
    openapi_url="/openapi.json" if is_development else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


app.include_router(authentication_router, prefix=settings.API_V1_PREFIX)
app.include_router(assets_router, prefix=settings.API_V1_PREFIX)
app.include_router(findings_router, prefix=settings.API_V1_PREFIX)
app.include_router(risk_router, prefix=settings.API_V1_PREFIX)
app.include_router(risk_analytics_router, prefix=settings.API_V1_PREFIX)
app.include_router(posture_router, prefix=settings.API_V1_PREFIX)
app.include_router(lifecycle_router, prefix=settings.API_V1_PREFIX)
app.include_router(aws_discovery_router, prefix=settings.API_V1_PREFIX)
app.include_router(attack_surface_router, prefix=settings.API_V1_PREFIX)
app.include_router(attack_path_router, prefix=settings.API_V1_PREFIX)
app.include_router(compliance_router, prefix=settings.API_V1_PREFIX)
app.include_router(remediation_router, prefix=settings.API_V1_PREFIX)


@app.get("/", tags=["System"])
async def root():
    return {
        "platform": settings.APP_NAME,
        "message": "Cloud Security Command Center",
        "version": settings.APP_VERSION,
        "status": "operational",
    }


@app.get(f"{settings.API_V1_PREFIX}/health", tags=["System"])
async def health_check():
    return {
        "status": "healthy",
        "service": "aegisnexus-api",
        "version": settings.APP_VERSION,
    }
