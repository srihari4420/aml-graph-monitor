"""Health check router for AML Graph Monitor."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from aml_graph.graph.builder import GraphBuilder, Neo4jConfig
from aml_graph.api.dependencies import get_neo4j_config
from aml_graph.monitoring.logging_setup import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/health", tags=["health"])


class HealthResponse(BaseModel):
    status: str
    neo4j_connected: bool
    timestamp: datetime
    version: str


@router.get("", response_model=HealthResponse)
def health_check(
    neo4j_config: Annotated[Neo4jConfig, Depends(get_neo4j_config)],
) -> HealthResponse:
    """Liveness check — verifies API is running and Neo4j is reachable."""
    with GraphBuilder(neo4j_config) as builder:
        neo4j_ok = builder.verify_connectivity()

    status = "healthy" if neo4j_ok else "degraded"
    logger.info("health_check", status=status, neo4j_connected=neo4j_ok)

    return HealthResponse(
        status=status,
        neo4j_connected=neo4j_ok,
        timestamp=datetime.now(tz=timezone.utc),
        version="0.1.0",
    )