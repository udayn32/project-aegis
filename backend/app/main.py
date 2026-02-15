"""
Project Aegis - Main FastAPI Application
Portable Log Analysis Tool for Isolated Networks
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import config
from app.api import ingest, search, alerts, dashboard, integrity


def create_app() -> FastAPI:
    app = FastAPI(
        title="Project Aegis",
        description=(
            "Portable Log Analysis Tool for Air-Gapped Networks. "
            "SIH 2024 - Problem Statement 25235. "
            "High-performance log ingestion, OCSF normalization, "
            "Sigma detection, statistical anomaly analysis, "
            "and forensic integrity via Merkle trees."
        ),
        version=config.version,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # CORS for Next.js frontend
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Register routers
    app.include_router(ingest.router)
    app.include_router(search.router)
    app.include_router(alerts.router)
    app.include_router(dashboard.router)
    app.include_router(integrity.router)

    @app.get("/")
    async def root():
        return {
            "name": config.app_name,
            "version": config.version,
            "status": "operational",
            "endpoints": {
                "dashboard": "/api/dashboard/stats",
                "ingest": "/api/ingest/upload",
                "search": "/api/search/",
                "alerts": "/api/alerts/",
                "integrity": "/api/integrity/merkle",
                "docs": "/docs",
            },
        }

    return app


app = create_app()
