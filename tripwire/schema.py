"""Transaction input model and the field schema the rule language sees."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .dsl.types import NUMBER, STRING, Type


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Card(_Strict):
    id: str = Field(min_length=1, max_length=64)
    country: str = Field(pattern=r"^[A-Z]{2}$")
    bin: str = Field(pattern=r"^\d{6,8}$")


class Account(_Strict):
    id: str = Field(min_length=1, max_length=64)
    age_days: int = Field(ge=0)
    email_domain: str | None = Field(default=None, max_length=255)


class Device(_Strict):
    id: str = Field(min_length=1, max_length=128)


class Ip(_Strict):
    address: str = Field(min_length=3, max_length=64)
    country: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")


class Transaction(_Strict):
    txn_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    timestamp: datetime
    amount: Decimal = Field(gt=0, max_digits=14, decimal_places=2)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    merchant_id: str = Field(min_length=1, max_length=64)
    mcc: str = Field(pattern=r"^\d{4}$", description="ISO 18245 merchant category code")
    channel: Literal["web", "app", "pos"]
    card: Card
    account: Account
    device: Device | None = None
    ip: Ip | None = None

    @field_validator("timestamp")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must include a timezone offset")
        return v.astimezone(UTC)


# Fields visible to rules. Optional sub-objects (device, ip) and optional
# fields become ``None`` (unknown) when absent.
FIELD_SCHEMA: dict[str, Type] = {
    "txn.amount": NUMBER,
    "txn.currency": STRING,
    "txn.merchant_id": STRING,
    "txn.mcc": STRING,
    "txn.channel": STRING,
    "txn.hour": NUMBER,
    "card.id": STRING,
    "card.country": STRING,
    "card.bin": STRING,
    "account.id": STRING,
    "account.age_days": NUMBER,
    "account.email_domain": STRING,
    "device.id": STRING,
    "ip.address": STRING,
    "ip.country": STRING,
}

# Entity keys whose event history is always recorded, so a newly activated
# rule has full velocity history from the moment it goes live.
DEFAULT_GROUP_FIELDS = ("card.id", "account.id", "device.id", "ip.address", "txn.merchant_id")


def flatten(txn: Transaction) -> dict[str, Any]:
    return {
        "txn.amount": float(txn.amount),
        "txn.currency": txn.currency,
        "txn.merchant_id": txn.merchant_id,
        "txn.mcc": txn.mcc,
        "txn.channel": txn.channel,
        "txn.hour": txn.timestamp.astimezone(UTC).hour,
        "card.id": txn.card.id,
        "card.country": txn.card.country,
        "card.bin": txn.card.bin,
        "account.id": txn.account.id,
        "account.age_days": txn.account.age_days,
        "account.email_domain": txn.account.email_domain,
        "device.id": txn.device.id if txn.device else None,
        "ip.address": txn.ip.address if txn.ip else None,
        "ip.country": txn.ip.country if txn.ip else None,
    }


def canonical_json(txn: Transaction) -> str:
    return json.dumps(txn.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))


def payload_hash(txn: Transaction) -> str:
    return hashlib.sha256(canonical_json(txn).encode()).hexdigest()
