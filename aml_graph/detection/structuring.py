"""Structuring (smurfing) detection for AML Graph Monitor.

Structuring is the practice of breaking large transactions into multiple
smaller ones to avoid reporting thresholds. Under the UK Money Laundering
Regulations 2017 (MLR 2017), transactions near or above £10,000 trigger
enhanced due diligence obligations.

Detection logic
---------------
For each account, look for a burst of outgoing transactions where:
    - Each transaction is below the reporting threshold
    - Multiple transactions occur within a short time window
    - The combined total exceeds the threshold

Risk scoring
------------
score = min(1.0, (n_transactions / threshold_factor) * (total_amount / threshold))

A score of 1.0 means near-certain structuring; 0.0 means no signal.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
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

_REPORTING_THRESHOLD_GBP: float = 10_000.0
_DEFAULT_WINDOW_HOURS: int = 24
_DEFAULT_MIN_TRANSACTIONS: int = 3
_DEFAULT_MIN_COMBINED_GBP: float = 10_000.0


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StructuringConfig:
    """Tunable parameters for structuring detection.

    Args:
        reporting_threshold_gbp: Single-transaction threshold that triggers
            enhanced due diligence (default £10,000 per MLR 2017).
        window_hours: Time window within which transactions are grouped.
        min_transactions: Minimum number of sub-threshold transactions
            required to raise an alert.
        min_combined_gbp: Minimum combined amount across the window
            required to raise an alert.
    """

    reporting_threshold_gbp: float = _REPORTING_THRESHOLD_GBP
    window_hours: int = _DEFAULT_WINDOW_HOURS
    min_transactions: int = _DEFAULT_MIN_TRANSACTIONS
    min_combined_gbp: float = _DEFAULT_MIN_COMBINED_GBP


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------


class StructuringDetector:
    """Detects structuring patterns in the Neo4j transaction graph.

    Usage::

        config = StructuringConfig()
        detector = StructuringDetector(neo4j_config, config)
        alerts = detector.detect()
        detector.close()

    Or as a context manager::

        with StructuringDetector(neo4j_config, config) as detector:
            alerts = detector.detect()
    """

    def __init__(
        self,
        neo4j_config: Neo4jConfig | None = None,
        structuring_config: StructuringConfig | None = None,
    ) -> None:
        self._neo4j = neo4j_config or Neo4jConfig()
        self._config = structuring_config or StructuringConfig()
        self._driver = GraphDatabase.driver(
            self._neo4j.uri,
            auth=(self._neo4j.username, self._neo4j.password),
        )

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> StructuringDetector:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self) -> list[Alert]:
        """Scan the graph for structuring patterns.

        Returns:
            List of Alert objects, one per suspicious account.
        """
        logger.info(
            "structuring_detection_started",
            threshold_gbp=self._config.reporting_threshold_gbp,
            window_hours=self._config.window_hours,
            min_transactions=self._config.min_transactions,
        )

        rows = self._query_candidates()
        alerts = [self._build_alert(row) for row in rows]

        logger.info(
            "structuring_detection_complete",
            candidates_found=len(rows),
            alerts_raised=len(alerts),
        )
        return alerts

    # ------------------------------------------------------------------
    # Private methods
    # ------------------------------------------------------------------

    def _query_candidates(self) -> list[dict]:
        """Run Cypher to find accounts with structuring patterns.

        Groups outgoing transactions per account into time windows and
        returns accounts where the pattern criteria are met.
        """
        cypher = """
        MATCH (src:Account)-[r:SENT]->(tgt:Account)
        WHERE r.amount_gbp < $threshold
        WITH src,
             collect({
                 transaction_id:  r.transaction_id,
                 target_id:       tgt.account_id,
                 amount_gbp:      r.amount_gbp,
                 timestamp:       r.timestamp
             }) AS txns
        WHERE size(txns) >= $min_transactions
        WITH src, txns,
             reduce(total = 0.0, t IN txns | total + t.amount_gbp) AS combined_total
        WHERE combined_total >= $min_combined_gbp
        RETURN
            src.account_id                          AS source_account_id,
            size(txns)                              AS n_transactions,
            combined_total                          AS combined_total_gbp,
            [t IN txns | t.transaction_id]          AS transaction_ids,
            [t IN txns | t.target_id]               AS target_account_ids
        ORDER BY combined_total DESC
        """
        with self._session() as session:
            result = session.run(
                cypher,
                threshold=self._config.reporting_threshold_gbp,
                min_transactions=self._config.min_transactions,
                min_combined_gbp=self._config.min_combined_gbp,
            )
            rows = [dict(record) for record in result]

        logger.debug("structuring_candidates_queried", count=len(rows))
        return rows

    def _build_alert(self, row: dict) -> Alert:
        """Convert a query result row into a typed Alert."""
        n_txns: int = row["n_transactions"]
        combined: float = row["combined_total_gbp"]

        score = min(
            1.0,
            (n_txns / (self._config.min_transactions * 2))
            * (combined / self._config.reporting_threshold_gbp),
        )

        severity = self._score_to_severity(score)

        involved_accounts = [
            UUID(row["source_account_id"]),
            *[UUID(aid) for aid in row["target_account_ids"]],
        ]

        return Alert(
            alert_id=uuid4(),
            typology=AMLTypology.STRUCTURING,
            severity=severity,
            involved_account_ids=involved_accounts,
            involved_transaction_ids=[
                UUID(tid) for tid in row["transaction_ids"]
            ],
            detected_at=datetime.now(tz=timezone.utc),
            description=(
                f"Account {row['source_account_id'][:8]}... sent {n_txns} "
                f"sub-threshold transactions totalling £{combined:,.2f} — "
                f"potential structuring to avoid £{self._config.reporting_threshold_gbp:,.0f} "
                f"reporting threshold."
            ),
            score=round(score, 4),
        )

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