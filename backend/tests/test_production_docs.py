def test_production_app_disables_api_documentation():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    production_app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    with TestClient(production_app) as production_client:
        assert production_client.get("/docs").status_code == 404
        assert production_client.get("/redoc").status_code == 404
        assert production_client.get("/openapi.json").status_code == 404
