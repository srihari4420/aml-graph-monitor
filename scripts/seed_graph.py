"""One-shot script to seed Neo4j with synthetic AML data.

Usage::

    python scripts/seed_graph.py
    python scripts/seed_graph.py --clear   # wipe graph first
"""

from __future__ import annotations

import argparse
import sys

from aml_graph.data.generator import GeneratorConfig, TransactionGenerator
from aml_graph.graph.builder import GraphBuilder, Neo4jConfig
from aml_graph.monitoring.logging_setup import LogLevel, configure_logging, get_logger


def main(clear: bool = False) -> int:
    configure_logging(log_level=LogLevel.INFO)
    logger = get_logger(__name__)

    logger.info("seed_started", clear=clear)

    # Generate synthetic data
    config = GeneratorConfig(
        n_customers=200,
        n_normal_transactions=2_000,
        n_structuring_groups=10,
        n_layering_chains=8,
        n_circular_flows=6,
        n_rapid_movement_bursts=8,
        seed=42,
    )
    generator = TransactionGenerator(config)
    dataset = generator.generate()

    # Load into Neo4j
    neo4j_config = Neo4jConfig()
    with GraphBuilder(neo4j_config) as builder:
        if not builder.verify_connectivity():
            logger.error("neo4j_unreachable")
            return 1

        if clear:
            logger.warning("clearing_graph")
            builder.clear_graph()

        result = builder.load(dataset)

    if not result.success:
        logger.error("seed_failed", errors=result.errors)
        return 1

    logger.info("seed_complete", **result.summary())
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed Neo4j with AML data")
    parser.add_argument(
        "--clear",
        action="store_true",
        help="Clear the graph before seeding",
    )
    args = parser.parse_args()
    sys.exit(main(clear=args.clear))