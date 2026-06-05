"""Community detection for AML Graph Monitor.

Identifies clusters of accounts that are unusually densely connected,
which may indicate coordinated money laundering networks. Uses the
Louvain community detection algorithm via NetworkX and python-louvain.

Detection logic
---------------
1. Pull all SENT relationships from Neo4j into a NetworkX directed graph.
2. Convert to undirected for community detection (Louvain requires this).
3. Run Louvain to partition accounts into communities.
4. Score each community by:
   - Internal edge density (edges / max possible edges)
   - Proportion of suspicious transactions within the community
   - Total value flowing through the community
5. Communities exceeding score thresholds raise alerts.

Risk scoring
------------
score = (density_weight * density)
      + (suspicious_weight * suspicious_ratio)
      + (volume_weight * normalised_volume)

where weights sum to 1.0.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Generator
from uuid import UUID, uuid4

import community as community_louvain
import networkx as nx
from neo4j import GraphDatabase, Session

from aml_graph.data.schemas import Alert, AlertSeverity, AMLTypology
from aml_graph.graph.builder import Neo4jConfig
from aml_graph.monitoring.logging_setup import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DENSITY_WEIGHT: float = 0.35
_SUSPICIOUS_WEIGHT: float = 0.35
_VOLUME_WEIGHT: float = 0.30
_HIGH_VOLUME_THRESHOLD: float = 50_000.0
_MIN_COMMUNITY_SIZE: int = 3

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CommunityConfig:
    """Tunable parameters for community detection.

    Args:
        min_community_size: Minimum accounts in a community to analyse.
        min_score_threshold: Communities below this score are ignored.
        louvain_resolution: Higher values produce smaller communities.
        density_weight: Weight of edge density in the risk score.
        suspicious_weight: Weight of suspicious transaction ratio in score.
        volume_weight: Weight of total transaction volume in score.
        high_volume_threshold: GBP volume above which volume score maxes out.
    """

    min_community_size: int = _MIN_COMMUNITY_SIZE
    min_score_threshold: float = 0.20
    louvain_resolution: float = 1.0
    density_weight: float = _DENSITY_WEIGHT
    suspicious_weight: float = _SUSPICIOUS_WEIGHT
    volume_weight: float = _VOLUME_WEIGHT
    high_volume_threshold: float = _HIGH_VOLUME_THRESHOLD


# ---------------------------------------------------------------------------
# Internal data containers
# ---------------------------------------------------------------------------


@dataclass
class _CommunityStats:
    """Intermediate statistics for a single detected community."""

    community_id: int
    account_ids: list[str]
    n_accounts: int
    n_edges: int
    n_suspicious_edges: int
    total_volume_gbp: float
    transaction_ids: list[str]
    density: float = field(init=False)
    suspicious_ratio: float = field(init=False)

    def __post_init__(self) -> None:
        max_edges = self.n_accounts * (self.n_accounts - 1)
        self.density = self.n_edges / max_edges if max_edges > 0 else 0.0
        self.suspicious_ratio = (
            self.n_suspicious_edges / self.n_edges if self.n_edges > 0 else 0.0
        )


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------


class CommunityDetector:
    """Detects suspicious account communities using Louvain algorithm.

    Usage::

        with CommunityDetector(neo4j_config, community_config) as detector:
            alerts = detector.detect()
    """

    def __init__(
        self,
        neo4j_config: Neo4jConfig | None = None,
        community_config: CommunityConfig | None = None,
    ) -> None:
        self._neo4j = neo4j_config or Neo4jConfig()
        self._config = community_config or CommunityConfig()
        self._driver = GraphDatabase.driver(
            self._neo4j.uri,
            auth=(self._neo4j.username, self._neo4j.password),
        )

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> CommunityDetector:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self) -> list[Alert]:
        """Run community detection and return alerts for suspicious clusters.

        Returns:
            List of Alert objects, one per suspicious community.
        """
        logger.info(
            "community_detection_started",
            min_community_size=self._config.min_community_size,
            min_score_threshold=self._config.min_score_threshold,
            louvain_resolution=self._config.louvain_resolution,
        )

        edges = self._fetch_edges()
        if not edges:
            logger.warning("community_detection_no_edges")
            return []

        graph = self._build_networkx_graph(edges)
        communities = self._run_louvain(graph)
        stats = self._compute_community_stats(communities, graph, edges)
        alerts = self._build_alerts(stats)

        logger.info(
            "community_detection_complete",
            total_communities=len(communities),
            analysed_communities=len(stats),
            alerts_raised=len(alerts),
        )
        return alerts

    # ------------------------------------------------------------------
    # Graph construction
    # ------------------------------------------------------------------

    def _fetch_edges(self) -> list[dict]:
        """Fetch all transaction edges from Neo4j."""
        cypher = """
        MATCH (src:Account)-[r:SENT]->(tgt:Account)
        RETURN
            src.account_id      AS source,
            tgt.account_id      AS target,
            r.transaction_id    AS transaction_id,
            r.amount_gbp        AS amount_gbp,
            r.is_suspicious     AS is_suspicious
        """
        with self._session() as session:
            result = session.run(cypher)
            edges = [dict(record) for record in result]

        logger.debug("edges_fetched", count=len(edges))
        return edges

    def _build_networkx_graph(self, edges: list[dict]) -> nx.DiGraph:
        """Build a directed NetworkX graph from edge records."""
        graph = nx.DiGraph()
        for edge in edges:
            graph.add_edge(
                edge["source"],
                edge["target"],
                transaction_id=edge["transaction_id"],
                amount_gbp=edge["amount_gbp"],
                is_suspicious=edge["is_suspicious"],
            )
        logger.debug(
            "networkx_graph_built",
            nodes=graph.number_of_nodes(),
            edges=graph.number_of_edges(),
        )
        return graph

    # ------------------------------------------------------------------
    # Louvain community detection
    # ------------------------------------------------------------------

    def _run_louvain(self, graph: nx.DiGraph) -> dict[str, int]:
        """Run Louvain on the undirected projection of the graph.

        Returns:
            Dict mapping account_id -> community_id.
        """
        undirected = graph.to_undirected()
        partition: dict[str, int] = community_louvain.best_partition(
            undirected,
            resolution=self._config.louvain_resolution,
            random_state=42,
        )
        n_communities = len(set(partition.values()))
        logger.debug("louvain_complete", n_communities=n_communities)
        return partition

    # ------------------------------------------------------------------
    # Community scoring
    # ------------------------------------------------------------------

    def _compute_community_stats(
        self,
        partition: dict[str, int],
        graph: nx.DiGraph,
        edges: list[dict],
    ) -> list[_CommunityStats]:
        """Compute statistics for each community above the minimum size."""
        from collections import defaultdict

        # Group accounts by community
        community_accounts: dict[int, list[str]] = defaultdict(list)
        for account_id, community_id in partition.items():
            community_accounts[community_id].append(account_id)

        # Build edge lookup for fast community-internal queries
        edge_lookup: dict[tuple[str, str], dict] = {
            (e["source"], e["target"]): e for e in edges
        }

        stats_list: list[_CommunityStats] = []

        for community_id, account_ids in community_accounts.items():
            if len(account_ids) < self._config.min_community_size:
                continue

            account_set = set(account_ids)
            internal_edges = [
                e for e in edges
                if e["source"] in account_set and e["target"] in account_set
            ]

            if not internal_edges:
                continue

            stats = _CommunityStats(
                community_id=community_id,
                account_ids=account_ids,
                n_accounts=len(account_ids),
                n_edges=len(internal_edges),
                n_suspicious_edges=sum(
                    1 for e in internal_edges if e["is_suspicious"]
                ),
                total_volume_gbp=sum(e["amount_gbp"] for e in internal_edges),
                transaction_ids=[e["transaction_id"] for e in internal_edges],
            )
            stats_list.append(stats)

        logger.debug(
            "community_stats_computed",
            total_communities=len(community_accounts),
            qualifying_communities=len(stats_list),
        )
        return stats_list

    # ------------------------------------------------------------------
    # Alert building
    # ------------------------------------------------------------------

    def _build_alerts(self, stats_list: list[_CommunityStats]) -> list[Alert]:
        """Score each community and build alerts for suspicious ones."""
        alerts: list[Alert] = []

        for stats in stats_list:
            score = self._compute_score(stats)
            if score < self._config.min_score_threshold:
                continue

            severity = self._score_to_severity(score)

            alert = Alert(
                alert_id=uuid4(),
                typology=AMLTypology.UNKNOWN,
                severity=severity,
                involved_account_ids=[UUID(aid) for aid in stats.account_ids],
                involved_transaction_ids=[
                    UUID(tid) for tid in stats.transaction_ids
                ],
                detected_at=datetime.now(tz=timezone.utc),
                description=(
                    f"Suspicious community #{stats.community_id} detected: "
                    f"{stats.n_accounts} accounts, {stats.n_edges} internal "
                    f"transactions, {stats.suspicious_ratio:.0%} suspicious, "
                    f"total volume £{stats.total_volume_gbp:,.2f}. "
                    f"Edge density: {stats.density:.3f}."
                ),
                score=round(score, 4),
            )
            alerts.append(alert)

        alerts.sort(key=lambda a: a.score, reverse=True)
        return alerts

    def _compute_score(self, stats: _CommunityStats) -> float:
        """Compute a normalised risk score for a community."""
        normalised_volume = min(
            1.0,
            stats.total_volume_gbp / self._config.high_volume_threshold,
        )
        score = (
            self._config.density_weight * stats.density
            + self._config.suspicious_weight * stats.suspicious_ratio
            + self._config.volume_weight * normalised_volume
        )
        return min(1.0, score)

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