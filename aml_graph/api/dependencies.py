"""FastAPI dependency injection for AML Graph Monitor.

Provides shared, request-scoped dependencies for Neo4j configuration
and detector instances. All detectors are created fresh per request
and closed cleanly after the response is sent.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Generator

from fastapi import Depends

from aml_graph.detection.community import CommunityConfig, CommunityDetector
from aml_graph.detection.layering import LayeringConfig, LayeringDetector
from aml_graph.detection.structuring import StructuringConfig, StructuringDetector
from aml_graph.graph.builder import Neo4jConfig
from aml_graph.monitoring.logging_setup import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Settings — loaded once at startup
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def get_neo4j_config() -> Neo4jConfig:
    """Return the Neo4j connection config (cached for app lifetime)."""
    return Neo4jConfig()


@lru_cache(maxsize=1)
def get_structuring_config() -> StructuringConfig:
    return StructuringConfig()


@lru_cache(maxsize=1)
def get_layering_config() -> LayeringConfig:
    return LayeringConfig()


@lru_cache(maxsize=1)
def get_community_config() -> CommunityConfig:
    return CommunityConfig()


# ---------------------------------------------------------------------------
# Request-scoped detector dependencies
# ---------------------------------------------------------------------------


def get_structuring_detector(
    neo4j_config: Annotated[Neo4jConfig, Depends(get_neo4j_config)],
    structuring_config: Annotated[StructuringConfig, Depends(get_structuring_config)],
) -> Generator[StructuringDetector, None, None]:
    """Yield a StructuringDetector, closing it after the request."""
    detector = StructuringDetector(neo4j_config, structuring_config)
    try:
        yield detector
    finally:
        detector.close()


def get_layering_detector(
    neo4j_config: Annotated[Neo4jConfig, Depends(get_neo4j_config)],
    layering_config: Annotated[LayeringConfig, Depends(get_layering_config)],
) -> Generator[LayeringDetector, None, None]:
    """Yield a LayeringDetector, closing it after the request."""
    detector = LayeringDetector(neo4j_config, layering_config)
    try:
        yield detector
    finally:
        detector.close()


def get_community_detector(
    neo4j_config: Annotated[Neo4jConfig, Depends(get_neo4j_config)],
    community_config: Annotated[CommunityConfig, Depends(get_community_config)],
) -> Generator[CommunityDetector, None, None]:
    """Yield a CommunityDetector, closing it after the request."""
    detector = CommunityDetector(neo4j_config, community_config)
    try:
        yield detector
    finally:
        detector.close()