"""Pydantic schemas for AML Graph Monitor domain objects.

All domain objects are immutable (frozen) and validated on construction.
These schemas are the single source of truth for data shape across the
generator, graph builder, detection engine, and API layers.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class RiskTier(str, Enum):
    """Customer risk classification per JMLSG guidance."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    PEP = "PEP"  # Politically Exposed Person


class AccountType(str, Enum):
    CURRENT = "CURRENT"
    SAVINGS = "SAVINGS"
    BUSINESS = "BUSINESS"
    OFFSHORE = "OFFSHORE"


class TransactionType(str, Enum):
    TRANSFER = "TRANSFER"
    CASH_DEPOSIT = "CASH_DEPOSIT"
    CASH_WITHDRAWAL = "CASH_WITHDRAWAL"
    FASTER_PAYMENT = "FASTER_PAYMENT"
    SWIFT = "SWIFT"
    CHAPS = "CHAPS"


class AlertSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AMLTypology(str, Enum):
    """Known AML pattern types this system detects."""

    STRUCTURING = "STRUCTURING"          # Smurfing — breaking large amounts into small ones
    LAYERING = "LAYERING"                # Rapid chain of transfers to obscure origin
    CIRCULAR_FLOW = "CIRCULAR_FLOW"      # Funds return to originator
    RAPID_MOVEMENT = "RAPID_MOVEMENT"    # High velocity through multiple accounts
    UNKNOWN = "UNKNOWN"


# ---------------------------------------------------------------------------
# Domain models
# ---------------------------------------------------------------------------


class Customer(BaseModel):
    """A bank customer. Immutable after construction."""

    model_config = {"frozen": True}

    customer_id: UUID
    full_name: str = Field(min_length=2, max_length=120)
    country_of_residence: str = Field(min_length=2, max_length=2)  # ISO 3166-1 alpha-2
    risk_tier: RiskTier
    is_pep: bool = False
    created_at: datetime

    @field_validator("country_of_residence")
    @classmethod
    def must_be_uppercase(cls, v: str) -> str:
        return v.upper()


class Account(BaseModel):
    """A bank account owned by a customer."""

    model_config = {"frozen": True}

    account_id: UUID
    customer_id: UUID
    account_type: AccountType
    currency: str = Field(min_length=3, max_length=3)  # ISO 4217
    opened_at: datetime
    is_active: bool = True

    @field_validator("currency")
    @classmethod
    def must_be_uppercase(cls, v: str) -> str:
        return v.upper()


class Transaction(BaseModel):
    """A financial transaction between two accounts."""

    model_config = {"frozen": True}

    transaction_id: UUID
    source_account_id: UUID
    target_account_id: UUID
    amount_gbp: float = Field(gt=0.0)
    transaction_type: TransactionType
    timestamp: datetime
    reference: str = Field(default="", max_length=140)

    # Ground-truth label injected by the generator (None = unknown / real data)
    is_suspicious: bool = False
    typology: AMLTypology = AMLTypology.UNKNOWN

    @model_validator(mode="after")
    def source_and_target_must_differ(self) -> Transaction:
        if self.source_account_id == self.target_account_id:
            raise ValueError("source_account_id and target_account_id must differ")
        return self


class Alert(BaseModel):
    """An AML alert raised by the detection engine."""

    model_config = {"frozen": True}

    alert_id: UUID
    typology: AMLTypology
    severity: AlertSeverity
    involved_account_ids: list[UUID]
    involved_transaction_ids: list[UUID]
    detected_at: datetime
    description: str = Field(min_length=1, max_length=500)
    score: float = Field(ge=0.0, le=1.0)  # Normalised risk score 0–1