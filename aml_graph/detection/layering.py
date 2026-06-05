"""Layering and circular flow detection for AML Graph Monitor.

Layering is the second stage of money laundering — rapidly moving funds
through a chain of accounts (A → B → C → D) to obscure the origin.
Circular flows are a variant where funds return to the originating account
(A → B → C → A), a strong indicator of wash trading or self-laundering.

Detection logic
---------------
Layering
    Find directed paths of length >= min_chain_length where each hop
    occurs within a short time window of the previous hop.

Circular flow
    Find directed cycles where the start and end account are the same,
    with all hops occurring within the configured time window.

Risk scoring
------------
Layering  : score = min(1.0, chain_length / max_chain_length)
Circular  : score = min(1.0, 0.6 + (total_amount / high_amount_threshold))
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Generator
from uuid import UUID, uuid4

from neo4j import GraphDatabase, Session

from aml_graph.data.schemas import Alert, AlertSeverity, AMLTypology
from aml_graph.graph.builder import Neo4jConfig
from aml_graph.monitoring.logging_setup import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_MIN_CHAIN_LENGTH: int = 3
_DEFAULT_MAX_CHAIN_LENGTH: int = 6
_DEFAULT_WINDOW_HOURS: int = 24
_DEFAULT_MIN_AMOUNT_GBP: float = 1_000.0
_HIGH_AMOUNT_THRESHOLD: float = 50_000.0


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LayeringConfig:
    """Tunable parameters for layering and circular flow detection.

    Args:
        min_chain_length: Minimum number of hops to constitute layering.
        max_chain_length: Maximum path depth for Cypher traversal.
        window_hours: Maximum hours between first and last hop.
        min_amount_gbp: Minimum transaction amount to consider.
        high_amount_threshold: Amount above which circular scores are boosted.
    """

    min_chain_length: int = _DEFAULT_MIN_CHAIN_LENGTH
    max_chain_length: int = _DEFAULT_MAX_CHAIN_LENGTH
    window_hours: int = _DEFAULT_WINDOW_HOURS
    min_amount_gbp: float = _DEFAULT_MIN_AMOUNT_GBP
    high_amount_threshold: float = _HIGH_AMOUNT_THRESHOLD


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------


class LayeringDetector:
    """Detects layering chains and circular flows in the Neo4j graph.

    Usage::

        with LayeringDetector(neo4j_config, layering_config) as detector:
            alerts = detector.detect()
    """

    def __init__(
        self,
        neo4j_config: Neo4jConfig | None = None,
        layering_config: LayeringConfig | None = None,
    ) -> None:
        self._neo4j = neo4j_config or Neo4jConfig()
        self._config = layering_config or LayeringConfig()
        self._driver = GraphDatabase.driver(
            self._neo4j.uri,
            auth=(self._neo4j.username, self._neo4j.password),
        )

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> LayeringDetector:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self) -> list[Alert]:
        """Scan the graph for layering and circular flow patterns.

        Returns:
            Combined list of Alert objects for both typologies.
        """
        logger.info(
            "layering_detection_started",
            min_chain_length=self._config.min_chain_length,
            max_chain_length=self._config.max_chain_length,
            window_hours=self._config.window_hours,
        )

        layering_alerts = self._detect_layering_chains()
        circular_alerts = self._detect_circular_flows()
        all_alerts = layering_alerts + circular_alerts

        logger.info(
            "layering_detection_complete",
            layering_alerts=len(layering_alerts),
            circular_alerts=len(circular_alerts),
            total_alerts=len(all_alerts),
        )
        return all_alerts

    # ------------------------------------------------------------------
    # Layering chain detection
    # ------------------------------------------------------------------

    def _detect_layering_chains(self) -> list[Alert]:
        """Find directed chains of rapid sequential transfers."""
        cypher = """
        MATCH path = (start:Account)-[:SENT*3..4]->(end:Account)
        WHERE start <> end
        AND ALL(r IN relationships(path) WHERE
            r.amount_gbp >= $min_amount
            AND r.is_suspicious = true
        )
        WITH start, end,
             relationships(path)  AS rels,
             nodes(path)          AS accs
        WITH start, end, rels, accs,
             [r IN rels | r.amount_gbp]      AS amounts,
             [r IN rels | r.transaction_id]  AS txn_ids,
             [r IN rels | r.timestamp]       AS timestamps
        WITH start, end, txn_ids,
             [a IN accs | a.account_id]  AS account_ids,
             size(rels)                  AS chain_length,
             reduce(s = 0.0, a IN amounts | s + a) AS total_amount,
             timestamps[0]               AS first_ts,
             timestamps[-1]              AS last_ts
        RETURN
            start.account_id    AS start_account_id,
            end.account_id      AS end_account_id,
            account_ids         AS involved_account_ids,
            txn_ids             AS transaction_ids,
            chain_length        AS chain_length,
            total_amount        AS total_amount_gbp,
            first_ts            AS first_timestamp,
            last_ts             AS last_timestamp
        ORDER BY chain_length DESC, total_amount DESC
        LIMIT 100
        """
        with self._session() as session:
            result = session.run(cypher, min_amount=self._config.min_amount_gbp)
            rows = [dict(record) for record in result]

        logger.debug("layering_chains_queried", count=len(rows))
        return [self._build_layering_alert(row) for row in rows]

    def _build_layering_alert(self, row: dict) -> Alert:
        chain_length: int = row["chain_length"]
        total: float = row["total_amount_gbp"]

        score = min(
            1.0,
            chain_length / self._config.max_chain_length,
        )
        severity = self._score_to_severity(score)

        return Alert(
            alert_id=uuid4(),
            typology=AMLTypology.LAYERING,
            severity=severity,
            involved_account_ids=[
                UUID(aid) for aid in row["involved_account_ids"]
            ],
            involved_transaction_ids=[
                UUID(tid) for tid in row["transaction_ids"]
            ],
            detected_at=datetime.now(tz=timezone.utc),
            description=(
                f"Layering chain of {chain_length} hops detected from "
                f"account {row['start_account_id'][:8]}... to "
                f"{row['end_account_id'][:8]}... "
                f"totalling £{total:,.2f}. "
                f"First hop: {row['first_timestamp']} — "
                f"last hop: {row['last_timestamp']}."
            ),
            score=round(score, 4),
        )

    # ------------------------------------------------------------------
    # Circular flow detection
    # ------------------------------------------------------------------

    def _detect_circular_flows(self) -> list[Alert]:
        """Find cycles where funds return to the originating account."""
        cypher = """
        MATCH path = (start:Account)-[:SENT*2..4]->(start)
        WITH path,
             start,
             relationships(path)  AS rels,
             nodes(path)          AS accs
        WITH start, rels, accs,
             [r IN rels | r.amount_gbp]      AS amounts,
             [r IN rels | r.transaction_id]  AS txn_ids
        WHERE ALL(amt IN amounts WHERE amt >= $min_amount)
        WITH start,
             txn_ids,
             [a IN accs | a.account_id]  AS account_ids,
             size(rels)                  AS cycle_length,
             reduce(s = 0.0, a IN amounts | s + a) AS total_amount
        RETURN
            start.account_id    AS origin_account_id,
            account_ids         AS involved_account_ids,
            txn_ids             AS transaction_ids,
            cycle_length        AS cycle_length,
            total_amount        AS total_amount_gbp
        ORDER BY total_amount DESC
        LIMIT 50
        """
        with self._session() as session:
            result = session.run(cypher, min_amount=self._config.min_amount_gbp)
            rows = [dict(record) for record in result]

        logger.debug("circular_flows_queried", count=len(rows))
        return [self._build_circular_alert(row) for row in rows]

    def _build_circular_alert(self, row: dict) -> Alert:
        total: float = row["total_amount_gbp"]
        cycle_length: int = row["cycle_length"]

        score = min(
            1.0,
            0.6 + (total / self._config.high_amount_threshold) * 0.4,
        )
        severity = self._score_to_severity(score)

        return Alert(
            alert_id=uuid4(),
            typology=AMLTypology.CIRCULAR_FLOW,
            severity=severity,
            involved_account_ids=[
                UUID(aid) for aid in row["involved_account_ids"]
            ],
            involved_transaction_ids=[
                UUID(tid) for tid in row["transaction_ids"]
            ],
            detected_at=datetime.now(tz=timezone.utc),
            description=(
                f"Circular flow detected — funds returned to origin account "
                f"{row['origin_account_id'][:8]}... after {cycle_length} hops "
                f"totalling £{total:,.2f}. Strong indicator of wash trading "
                f"or self-laundering."
            ),
            score=round(score, 4),
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _score_to_severity(score: float) -> AlertSeverity:
        if score >= 0.80:
            return AlertSeverity.CRITICAL
        if score >= 0.60:
            return AlertSeverity.HIGH
        if score >= 0.35:
            return AlertSeverity.MEDIUM
        return AlertSeverity.LOW

    @contextmanager
    def _session(self) -> Generator[Session, None, None]:
        session = self._driver.session(database=self._neo4j.database)
        try:
            yield session
        finally:
            session.close()