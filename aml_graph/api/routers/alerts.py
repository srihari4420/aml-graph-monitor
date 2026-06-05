"""Alert detection router for AML Graph Monitor.

Exposes endpoints to trigger each detector individually or all at once.
Each POST endpoint runs the relevant detector against the live Neo4j
graph and returns typed Alert objects.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from aml_graph.api.dependencies import (
    get_community_detector,
    get_layering_detector,
    get_structuring_detector,
)
from aml_graph.data.schemas import Alert, AMLTypology
from aml_graph.detection.community import CommunityDetector
from aml_graph.detection.layering import LayeringDetector
from aml_graph.detection.structuring import StructuringDetector
from aml_graph.monitoring.logging_setup import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/detect", tags=["detection"])


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class DetectionResponse(BaseModel):
    """Response envelope for a single detector run."""

    typology: str
    alerts_raised: int
    alerts: list[Alert]
    detected_at: datetime
    duration_ms: float


class FullDetectionResponse(BaseModel):
    """Response envelope for a full all-detectors run."""

    total_alerts: int
    structuring_alerts: int
    layering_alerts: int
    circular_flow_alerts: int
    community_alerts: int
    alerts: list[Alert]
    detected_at: datetime
    duration_ms: float


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post(
    "/structuring",
    response_model=DetectionResponse,
    summary="Detect structuring (smurfing) patterns",
)
def detect_structuring(
    detector: Annotated[StructuringDetector, Depends(get_structuring_detector)],
) -> DetectionResponse:
    """Run the structuring detector against the live graph."""
    start = datetime.now(tz=timezone.utc)
    try:
        alerts = detector.detect()
    except Exception as exc:
        logger.error("structuring_endpoint_error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Structuring detection failed: {exc}",
        ) from exc

    duration_ms = (datetime.now(tz=timezone.utc) - start).total_seconds() * 1000
    return DetectionResponse(
        typology=AMLTypology.STRUCTURING.value,
        alerts_raised=len(alerts),
        alerts=alerts,
        detected_at=start,
        duration_ms=round(duration_ms, 2),
    )


@router.post(
    "/layering",
    response_model=DetectionResponse,
    summary="Detect layering chains and circular flows",
)
def detect_layering(
    detector: Annotated[LayeringDetector, Depends(get_layering_detector)],
) -> DetectionResponse:
    """Run the layering and circular flow detector against the live graph."""
    start = datetime.now(tz=timezone.utc)
    try:
        alerts = detector.detect()
    except Exception as exc:
        logger.error("layering_endpoint_error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Layering detection failed: {exc}",
        ) from exc

    duration_ms = (datetime.now(tz=timezone.utc) - start).total_seconds() * 1000
    return DetectionResponse(
        typology="LAYERING_AND_CIRCULAR",
        alerts_raised=len(alerts),
        alerts=alerts,
        detected_at=start,
        duration_ms=round(duration_ms, 2),
    )


@router.post(
    "/community",
    response_model=DetectionResponse,
    summary="Detect suspicious account communities",
)
def detect_community(
    detector: Annotated[CommunityDetector, Depends(get_community_detector)],
) -> DetectionResponse:
    """Run the Louvain community detector against the live graph."""
    start = datetime.now(tz=timezone.utc)
    try:
        alerts = detector.detect()
    except Exception as exc:
        logger.error("community_endpoint_error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Community detection failed: {exc}",
        ) from exc

    duration_ms = (datetime.now(tz=timezone.utc) - start).total_seconds() * 1000
    return DetectionResponse(
        typology=AMLTypology.UNKNOWN.value,
        alerts_raised=len(alerts),
        alerts=alerts,
        detected_at=start,
        duration_ms=round(duration_ms, 2),
    )


@router.post(
    "/all",
    response_model=FullDetectionResponse,
    summary="Run all detectors and return combined results",
)
def detect_all(
    structuring_detector: Annotated[StructuringDetector, Depends(get_structuring_detector)],
    layering_detector: Annotated[LayeringDetector, Depends(get_layering_detector)],
    community_detector: Annotated[CommunityDetector, Depends(get_community_detector)],
) -> FullDetectionResponse:
    """Run all three detectors and return a combined alert summary."""
    start = datetime.now(tz=timezone.utc)
    try:
        structuring_alerts = structuring_detector.detect()
        layering_alerts = layering_detector.detect()
        community_alerts = community_detector.detect()
    except Exception as exc:
        logger.error("full_detection_error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Full detection failed: {exc}",
        ) from exc

    circular = [
        a for a in layering_alerts
        if a.typology == AMLTypology.CIRCULAR_FLOW
    ]
    layering_only = [
        a for a in layering_alerts
        if a.typology == AMLTypology.LAYERING
    ]
    all_alerts = structuring_alerts + layering_alerts + community_alerts
    all_alerts.sort(key=lambda a: a.score, reverse=True)

    duration_ms = (datetime.now(tz=timezone.utc) - start).total_seconds() * 1000

    logger.info(
        "full_detection_complete",
        total_alerts=len(all_alerts),
        duration_ms=round(duration_ms, 2),
    )

    return FullDetectionResponse(
        total_alerts=len(all_alerts),
        structuring_alerts=len(structuring_alerts),
        layering_alerts=len(layering_only),
        circular_flow_alerts=len(circular),
        community_alerts=len(community_alerts),
        alerts=all_alerts,
        detected_at=start,
        duration_ms=round(duration_ms, 2),
    )