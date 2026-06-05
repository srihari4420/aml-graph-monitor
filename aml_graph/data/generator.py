"""Synthetic transaction data generator for AML Graph Monitor.

Generates a realistic population of customers, accounts, and transactions
with known AML typologies injected at a configurable rate. The injected
patterns provide ground-truth labels for detection validation.

Typologies injected
-------------------
- STRUCTURING   : Multiple sub-threshold transactions from one account
- LAYERING      : Rapid chain A → B → C → D to obscure origin
- CIRCULAR_FLOW : Funds leave an account and return to it via intermediaries
- RAPID_MOVEMENT: High-velocity fan-out from a single account
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Final
from uuid import UUID, uuid4

from faker import Faker

from aml_graph.data.schemas import (
    Account,
    AccountType,
    AMLTypology,
    AlertSeverity,
    Customer,
    RiskTier,
    Transaction,
    TransactionType,
)
from aml_graph.monitoring.logging_setup import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# UK reporting threshold — transactions near this trigger structuring alerts
_STRUCTURING_THRESHOLD_GBP: Final[float] = 10_000.0
_STRUCTURING_FRACTION: Final[float] = 0.85  # sub-threshold amount as fraction

_MIN_NORMAL_AMOUNT: Final[float] = 10.0
_MAX_NORMAL_AMOUNT: Final[float] = 25_000.0

_LAYERING_CHAIN_LENGTH: Final[int] = 4   # A → B → C → D
_RAPID_FAN_OUT_COUNT: Final[int] = 5     # one source → 5 targets

_SUPPORTED_CURRENCIES: Final[list[str]] = ["GBP", "EUR", "USD"]
_SUPPORTED_COUNTRIES: Final[list[str]] = ["GB", "DE", "FR", "NL", "AE", "SG", "NG"]


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GeneratorConfig:
    """Immutable configuration for the synthetic data generator.

    Args:
        n_customers: Total number of customers to generate.
        n_normal_transactions: Number of legitimate background transactions.
        n_structuring_groups: How many structuring clusters to inject.
        n_layering_chains: How many layering chains to inject.
        n_circular_flows: How many circular-flow patterns to inject.
        n_rapid_movement_bursts: How many rapid-movement bursts to inject.
        seed: Random seed for reproducibility. None = non-deterministic.
        start_date: Earliest transaction timestamp.
        end_date: Latest transaction timestamp.
    """

    n_customers: int = 200
    n_normal_transactions: int = 2_000
    n_structuring_groups: int = 10
    n_layering_chains: int = 8
    n_circular_flows: int = 6
    n_rapid_movement_bursts: int = 8
    seed: int | None = 42
    start_date: datetime = field(
        default_factory=lambda: datetime(2024, 1, 1, tzinfo=timezone.utc)
    )
    end_date: datetime = field(
        default_factory=lambda: datetime(2024, 12, 31, tzinfo=timezone.utc)
    )


# ---------------------------------------------------------------------------
# Output container
# ---------------------------------------------------------------------------


@dataclass
class GeneratedDataset:
    """Container for all generated domain objects.

    Attributes:
        customers: All generated customers keyed by customer_id.
        accounts: All generated accounts keyed by account_id.
        transactions: All transactions (normal + suspicious) in insertion order.
    """

    customers: dict[UUID, Customer] = field(default_factory=dict)
    accounts: dict[UUID, Account] = field(default_factory=dict)
    transactions: list[Transaction] = field(default_factory=list)

    @property
    def suspicious_transactions(self) -> list[Transaction]:
        return [t for t in self.transactions if t.is_suspicious]

    @property
    def normal_transactions(self) -> list[Transaction]:
        return [t for t in self.transactions if not t.is_suspicious]

    def summary(self) -> dict[str, int]:
        from collections import Counter

        typology_counts = Counter(
            t.typology.value for t in self.suspicious_transactions
        )
        return {
            "total_customers": len(self.customers),
            "total_accounts": len(self.accounts),
            "total_transactions": len(self.transactions),
            "suspicious_transactions": len(self.suspicious_transactions),
            "normal_transactions": len(self.normal_transactions),
            **{f"typology_{k}": v for k, v in typology_counts.items()},
        }


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------


class TransactionGenerator:
    """Generates synthetic AML training data with injected typologies.

    Usage::

        config = GeneratorConfig(n_customers=200, seed=42)
        generator = TransactionGenerator(config)
        dataset = generator.generate()
        print(dataset.summary())
    """

    def __init__(self, config: GeneratorConfig | None = None) -> None:
        self._config = config or GeneratorConfig()
        self._rng = random.Random(self._config.seed)
        self._fake = Faker("en_GB")
        if self._config.seed is not None:
            Faker.seed(self._config.seed)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate(self) -> GeneratedDataset:
        """Generate the full synthetic dataset.

        Returns:
            GeneratedDataset with customers, accounts, and transactions.
        """
        logger.info(
            "generation_started",
            n_customers=self._config.n_customers,
            n_normal_transactions=self._config.n_normal_transactions,
            seed=self._config.seed,
        )

        dataset = GeneratedDataset()

        self._generate_customers(dataset)
        self._generate_accounts(dataset)
        self._generate_normal_transactions(dataset)
        self._inject_structuring(dataset)
        self._inject_layering(dataset)
        self._inject_circular_flows(dataset)
        self._inject_rapid_movement(dataset)

        # Shuffle so suspicious transactions are not all at the end
        self._rng.shuffle(dataset.transactions)

        logger.info("generation_complete", **dataset.summary())
        return dataset

    # ------------------------------------------------------------------
    # Customer + account generation
    # ------------------------------------------------------------------

    def _generate_customers(self, dataset: GeneratedDataset) -> None:
        risk_weights = [
            (RiskTier.LOW, 0.60),
            (RiskTier.MEDIUM, 0.25),
            (RiskTier.HIGH, 0.10),
            (RiskTier.PEP, 0.05),
        ]
        tiers, weights = zip(*risk_weights)

        for _ in range(self._config.n_customers):
            customer = Customer(
                customer_id=uuid4(),
                full_name=self._fake.name(),
                country_of_residence=self._rng.choice(_SUPPORTED_COUNTRIES),
                risk_tier=self._rng.choices(tiers, weights=weights, k=1)[0],
                is_pep=self._rng.random() < 0.05,
                created_at=self._random_timestamp(),
            )
            dataset.customers[customer.customer_id] = customer

        logger.debug("customers_generated", count=len(dataset.customers))

    def _generate_accounts(self, dataset: GeneratedDataset) -> None:
        type_weights = [
            (AccountType.CURRENT, 0.50),
            (AccountType.SAVINGS, 0.25),
            (AccountType.BUSINESS, 0.20),
            (AccountType.OFFSHORE, 0.05),
        ]
        types, weights = zip(*type_weights)

        for customer_id in dataset.customers:
            # Each customer gets 1–3 accounts
            n_accounts = self._rng.randint(1, 3)
            for _ in range(n_accounts):
                account = Account(
                    account_id=uuid4(),
                    customer_id=customer_id,
                    account_type=self._rng.choices(types, weights=weights, k=1)[0],
                    currency=self._rng.choice(_SUPPORTED_CURRENCIES),
                    opened_at=self._random_timestamp(),
                )
                dataset.accounts[account.account_id] = account

        logger.debug("accounts_generated", count=len(dataset.accounts))

    # ------------------------------------------------------------------
    # Normal transactions
    # ------------------------------------------------------------------

    def _generate_normal_transactions(self, dataset: GeneratedDataset) -> None:
        account_ids = list(dataset.accounts.keys())

        for _ in range(self._config.n_normal_transactions):
            src, tgt = self._rng.sample(account_ids, k=2)
            txn = Transaction(
                transaction_id=uuid4(),
                source_account_id=src,
                target_account_id=tgt,
                amount_gbp=round(
                    self._rng.uniform(_MIN_NORMAL_AMOUNT, _MAX_NORMAL_AMOUNT), 2
                ),
                transaction_type=self._rng.choice(list(TransactionType)),
                timestamp=self._random_timestamp(),
                reference=self._fake.bothify(text="REF-??##??##"),
                is_suspicious=False,
                typology=AMLTypology.UNKNOWN,
            )
            dataset.transactions.append(txn)

        logger.debug(
            "normal_transactions_generated",
            count=self._config.n_normal_transactions,
        )

    # ------------------------------------------------------------------
    # AML pattern injection
    # ------------------------------------------------------------------

    def _inject_structuring(self, dataset: GeneratedDataset) -> None:
        """Inject structuring (smurfing) patterns.

        One source account sends multiple sub-threshold amounts to
        different target accounts within a short window.
        """
        account_ids = list(dataset.accounts.keys())

        for group_idx in range(self._config.n_structuring_groups):
            src = self._rng.choice(account_ids)
            base_time = self._random_timestamp()
            n_splits = self._rng.randint(3, 7)

            targets = self._rng.sample(
                [a for a in account_ids if a != src],
                k=min(n_splits, len(account_ids) - 1),
            )

            for i, tgt in enumerate(targets):
                amount = round(
                    _STRUCTURING_THRESHOLD_GBP
                    * _STRUCTURING_FRACTION
                    * self._rng.uniform(0.80, 0.99),
                    2,
                )
                txn = Transaction(
                    transaction_id=uuid4(),
                    source_account_id=src,
                    target_account_id=tgt,
                    amount_gbp=amount,
                    transaction_type=TransactionType.FASTER_PAYMENT,
                    timestamp=base_time + timedelta(hours=i * self._rng.randint(1, 4)),
                    reference=self._fake.bothify(text="STRC-??##"),
                    is_suspicious=True,
                    typology=AMLTypology.STRUCTURING,
                )
                dataset.transactions.append(txn)

        logger.debug(
            "structuring_injected",
            groups=self._config.n_structuring_groups,
        )

    def _inject_layering(self, dataset: GeneratedDataset) -> None:
        """Inject layering chains: A → B → C → D.

        Funds pass through a chain of accounts in rapid succession
        to obscure the original source.
        """
        account_ids = list(dataset.accounts.keys())

        for _ in range(self._config.n_layering_chains):
            chain = self._rng.sample(account_ids, k=_LAYERING_CHAIN_LENGTH)
            base_time = self._random_timestamp()
            amount = round(self._rng.uniform(5_000.0, 50_000.0), 2)

            for hop, (src, tgt) in enumerate(zip(chain, chain[1:])):
                txn = Transaction(
                    transaction_id=uuid4(),
                    source_account_id=src,
                    target_account_id=tgt,
                    amount_gbp=round(amount * self._rng.uniform(0.92, 0.99), 2),
                    transaction_type=TransactionType.SWIFT,
                    timestamp=base_time + timedelta(minutes=hop * self._rng.randint(10, 60)),
                    reference=self._fake.bothify(text="LAY-??##"),
                    is_suspicious=True,
                    typology=AMLTypology.LAYERING,
                )
                dataset.transactions.append(txn)

        logger.debug("layering_injected", chains=self._config.n_layering_chains)

    def _inject_circular_flows(self, dataset: GeneratedDataset) -> None:
        """Inject circular flow patterns: A → B → C → A.

        Funds eventually return to the originating account,
        a strong indicator of wash trading or self-laundering.
        """
        account_ids = list(dataset.accounts.keys())

        for _ in range(self._config.n_circular_flows):
            loop_length = self._rng.randint(3, 5)
            chain = self._rng.sample(account_ids, k=loop_length)
            chain.append(chain[0])  # close the loop

            base_time = self._random_timestamp()
            amount = round(self._rng.uniform(2_000.0, 30_000.0), 2)

            for hop, (src, tgt) in enumerate(zip(chain, chain[1:])):
                txn = Transaction(
                    transaction_id=uuid4(),
                    source_account_id=src,
                    target_account_id=tgt,
                    amount_gbp=round(amount * self._rng.uniform(0.90, 1.00), 2),
                    transaction_type=TransactionType.TRANSFER,
                    timestamp=base_time + timedelta(hours=hop * self._rng.randint(1, 12)),
                    reference=self._fake.bothify(text="CIRC-??##"),
                    is_suspicious=True,
                    typology=AMLTypology.CIRCULAR_FLOW,
                )
                dataset.transactions.append(txn)

        logger.debug(
            "circular_flows_injected",
            flows=self._config.n_circular_flows,
        )

    def _inject_rapid_movement(self, dataset: GeneratedDataset) -> None:
        """Inject rapid movement bursts: one source fans out to many targets.

        High-velocity fan-out from a single account in a short window
        suggests an account is being used as a pass-through node.
        """
        account_ids = list(dataset.accounts.keys())

        for _ in range(self._config.n_rapid_movement_bursts):
            src = self._rng.choice(account_ids)
            base_time = self._random_timestamp()

            targets = self._rng.sample(
                [a for a in account_ids if a != src],
                k=min(_RAPID_FAN_OUT_COUNT, len(account_ids) - 1),
            )

            for i, tgt in enumerate(targets):
                txn = Transaction(
                    transaction_id=uuid4(),
                    source_account_id=src,
                    target_account_id=tgt,
                    amount_gbp=round(self._rng.uniform(500.0, 9_999.0), 2),
                    transaction_type=TransactionType.FASTER_PAYMENT,
                    timestamp=base_time + timedelta(minutes=i * self._rng.randint(1, 10)),
                    reference=self._fake.bothify(text="RAPID-??##"),
                    is_suspicious=True,
                    typology=AMLTypology.RAPID_MOVEMENT,
                )
                dataset.transactions.append(txn)

        logger.debug(
            "rapid_movement_injected",
            bursts=self._config.n_rapid_movement_bursts,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _random_timestamp(self) -> datetime:
        """Return a random UTC timestamp within the configured date range."""
        delta = self._config.end_date - self._config.start_date
        random_seconds = self._rng.randint(0, int(delta.total_seconds()))
        return self._config.start_date + timedelta(seconds=random_seconds)