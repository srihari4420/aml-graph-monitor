"""FastAPI application entry point for AML Graph Monitor.

Mounts all routers, configures startup/shutdown logging, and exposes
the ASGI app for uvicorn.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from aml_graph.api.routers import alerts, health
from aml_graph.monitoring.logging_setup import LogLevel, configure_logging, get_logger

configure_logging(log_level=LogLevel.INFO)
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Handle application startup and shutdown."""
    logger.info("aml_api_starting", version="0.1.0")
    yield
    logger.info("aml_api_shutdown")


app = FastAPI(
    title="AML Graph Monitor",
    description=(
        "Anti-Money Laundering pattern detection API. "
        "Detects structuring, layering, circular flows, and suspicious "
        "account communities using Neo4j graph analysis."
    ),
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount routers
app.include_router(health.router)
app.include_router(alerts.router)


@app.get("/", include_in_schema=False)
def root() -> JSONResponse:
    return JSONResponse(
        content={
            "service": "AML Graph Monitor",
            "version": "0.1.0",
            "docs": "/docs",
            "health": "/health",
        }
    )