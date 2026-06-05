"""Neo4j graph builder for AML Graph Monitor.

Responsible for taking generated domain objects (customers, accounts,
transactions) and loading them into Neo4j as a property graph.

Graph schema
------------
Nodes
    (:Customer {customer_id, full_name, country, risk_tier, is_pep})
    (:Account  {account_id, account_type, currency, is_active})
Relationships
    (:Customer)-[:OWNS]->(:Account)
    (:Account)-[:SENT {transaction_id, amount_gbp, type, timestamp,
                        is_suspicious, typology}]->(:Account)
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Generator

from neo4j import GraphDatabase, Session
from neo4j.exceptions import Neo4jError, ServiceUnavailable

from aml_graph.data.generator import GeneratedDataset
from aml_graph.data.schemas import Account, Customer, Transaction
from aml_graph.monitoring.logging_setup import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Neo4jConfig:
    """Connection configuration for Neo4j.

    Args:
        uri: Bolt URI for the Neo4j instance.
        username: Neo4j username.
        password: Neo4j password.
        database: Target database name.
        batch_size: Number of records per UNWIND batch write.
    """

    uri: str = "bolt://localhost:7687"
    username: str = "neo4j"
    password: str = "amlpassword123"
    database: str = "neo4j"
    batch_size: int = 500


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------


@dataclass
class LoadResult:
    """Summary of a graph load operation."""

    customers_created: int = 0
    accounts_created: int = 0
    owns_relationships_created: int = 0
    sent_relationships_created: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return len(self.errors) == 0

    def summary(self) -> dict[str, int | bool]:
        return {
            "customers_created": self.customers_created,
            "accounts_created": self.accounts_created,
            "owns_relationships_created": self.owns_relationships_created,
            "sent_relationships_created": self.sent_relationships_created,
            "errors": len(self.errors),
            "success": self.success,
        }


# ---------------------------------------------------------------------------
# Graph builder
# ---------------------------------------------------------------------------


class GraphBuilder:
    """Loads a GeneratedDataset into Neo4j as a property graph.

    Usage::

        config = Neo4jConfig()
        builder = GraphBuilder(config)
        result = builder.load(dataset)
        print(result.summary())
        builder.close()

    Or use as a context manager::

        with GraphBuilder(config) as builder:
            result = builder.load(dataset)
    """

    def __init__(self, config: Neo4jConfig | None = None) -> None:
        self._config = config or Neo4jConfig()
        self._driver = GraphDatabase.driver(
            self._config.uri,
            auth=(self._config.username, self._config.password),
        )
        logger.info(
            "neo4j_driver_created",
            uri=self._config.uri,
            database=self._config.database,
        )

    def close(self) -> None:
        """Close the underlying Neo4j driver."""
        self._driver.close()
        logger.info("neo4j_driver_closed")

    def __enter__(self) -> GraphBuilder:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def verify_connectivity(self) -> bool:
        """Ping Neo4j and return True if reachable.

        Returns:
            True if Neo4j responds, False otherwise.
        """
        try:
            self._driver.verify_connectivity()
            logger.info("neo4j_connectivity_ok", uri=self._config.uri)
            return True
        except ServiceUnavailable as exc:
            logger.error("neo4j_connectivity_failed", error=str(exc))
            return False

    def create_constraints(self) -> None:
        """Create uniqueness constraints and indexes.

        Idempotent — safe to call multiple times.
        """
        constraints = [
            "CREATE CONSTRAINT customer_id_unique IF NOT EXISTS "
            "FOR (c:Customer) REQUIRE c.customer_id IS UNIQUE",
            "CREATE CONSTRAINT account_id_unique IF NOT EXISTS "
            "FOR (a:Account) REQUIRE a.account_id IS UNIQUE",
            "CREATE CONSTRAINT transaction_id_unique IF NOT EXISTS "
            "FOR ()-[r:SENT]-() REQUIRE r.transaction_id IS UNIQUE",
            "CREATE INDEX account_type_idx IF NOT EXISTS "
            "FOR (a:Account) ON (a.account_type)",
            "CREATE INDEX transaction_suspicious_idx IF NOT EXISTS "
            "FOR ()-[r:SENT]-() ON (r.is_suspicious)",
        ]

        with self._session() as session:
            for cypher in constraints:
                try:
                    session.run(cypher)
                    logger.debug("constraint_created", cypher=cypher[:60])
                except Neo4jError as exc:
                    logger.warning("constraint_skipped", error=str(exc))

        logger.info("constraints_created")

    def clear_graph(self) -> None:
        """Delete all nodes and relationships.

        WARNING: Destructive. Used for test resets and re-seeding.
        """
        with self._session() as session:
            session.run("MATCH (n) DETACH DELETE n")
        logger.warning("graph_cleared")

    def load(self, dataset: GeneratedDataset) -> LoadResult:
        """Load a full GeneratedDataset into Neo4j.

        Runs in batches to avoid memory pressure on large datasets.

        Args:
            dataset: The generated dataset to load.

        Returns:
            LoadResult with counts of created nodes and relationships.
        """
        result = LoadResult()

        logger.info(
            "graph_load_started",
            customers=len(dataset.customers),
            accounts=len(dataset.accounts),
            transactions=len(dataset.transactions),
        )

        self.create_constraints()
        self._load_customers(dataset, result)
        self._load_accounts(dataset, result)
        self._load_owns_relationships(dataset, result)
        self._load_transactions(dataset, result)

        logger.info("graph_load_complete", **result.summary())
        return result

    # ------------------------------------------------------------------
    # Private loaders
    # ------------------------------------------------------------------

    def _load_customers(
        self,
        dataset: GeneratedDataset,
        result: LoadResult,
    ) -> None:
        customers = list(dataset.customers.values())
        cypher = """
        UNWIND $batch AS row
        MERGE (c:Customer {customer_id: row.customer_id})
        SET c.full_name            = row.full_name,
            c.country              = row.country,
            c.risk_tier            = row.risk_tier,
            c.is_pep               = row.is_pep
        """
        for batch in self._batches(customers):
            rows = [
                {
                    "customer_id": str(c.customer_id),
                    "full_name": c.full_name,
                    "country": c.country_of_residence,
                    "risk_tier": c.risk_tier.value,
                    "is_pep": c.is_pep,
                }
                for c in batch
            ]
            with self._session() as session:
                session.run(cypher, batch=rows)
            result.customers_created += len(batch)

        logger.debug("customers_loaded", count=result.customers_created)

    def _load_accounts(
        self,
        dataset: GeneratedDataset,
        result: LoadResult,
    ) -> None:
        accounts = list(dataset.accounts.values())
        cypher = """
        UNWIND $batch AS row
        MERGE (a:Account {account_id: row.account_id})
        SET a.account_type = row.account_type,
            a.currency     = row.currency,
            a.is_active    = row.is_active
        """
        for batch in self._batches(accounts):
            rows = [
                {
                    "account_id": str(a.account_id),
                    "account_type": a.account_type.value,
                    "currency": a.currency,
                    "is_active": a.is_active,
                }
                for a in batch
            ]
            with self._session() as session:
                session.run(cypher, batch=rows)
            result.accounts_created += len(batch)

        logger.debug("accounts_loaded", count=result.accounts_created)

    def _load_owns_relationships(
        self,
        dataset: GeneratedDataset,
        result: LoadResult,
    ) -> None:
        accounts = list(dataset.accounts.values())
        cypher = """
        UNWIND $batch AS row
        MATCH (c:Customer {customer_id: row.customer_id})
        MATCH (a:Account  {account_id:  row.account_id})
        MERGE (c)-[:OWNS]->(a)
        """
        for batch in self._batches(accounts):
            rows = [
                {
                    "customer_id": str(a.customer_id),
                    "account_id": str(a.account_id),
                }
                for a in batch
            ]
            with self._session() as session:
                session.run(cypher, batch=rows)
            result.owns_relationships_created += len(batch)

        logger.debug(
            "owns_relationships_loaded",
            count=result.owns_relationships_created,
        )

    def _load_transactions(
        self,
        dataset: GeneratedDataset,
        result: LoadResult,
    ) -> None:
        cypher = """
        UNWIND $batch AS row
        MATCH (src:Account {account_id: row.source_account_id})
        MATCH (tgt:Account {account_id: row.target_account_id})
        MERGE (src)-[r:SENT {transaction_id: row.transaction_id}]->(tgt)
        SET r.amount_gbp        = row.amount_gbp,
            r.transaction_type  = row.transaction_type,
            r.timestamp         = row.timestamp,
            r.is_suspicious     = row.is_suspicious,
            r.typology          = row.typology,
            r.reference         = row.reference
        """
        for batch in self._batches(dataset.transactions):
            rows = [
                {
                    "transaction_id": str(t.transaction_id),
                    "source_account_id": str(t.source_account_id),
                    "target_account_id": str(t.target_account_id),
                    "amount_gbp": t.amount_gbp,
                    "transaction_type": t.transaction_type.value,
                    "timestamp": t.timestamp.isoformat(),
                    "is_suspicious": t.is_suspicious,
                    "typology": t.typology.value,
                    "reference": t.reference,
                }
                for t in batch
            ]
            with self._session() as session:
                session.run(cypher, batch=rows)
            result.sent_relationships_created += len(batch)

        logger.debug(
            "transactions_loaded",
            count=result.sent_relationships_created,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @contextmanager
    def _session(self) -> Generator[Session, None, None]:
        """Yield a Neo4j session, closing it on exit."""
        session = self._driver.session(database=self._config.database)
        try:
            yield session
        finally:
            session.close()

    def _batches(self, items: list, size: int | None = None) -> Generator:
        """Yield successive batches from a list."""
        batch_size = size or self._config.batch_size
        for i in range(0, len(items), batch_size):
            yield items[i : i + batch_size]