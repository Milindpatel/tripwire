"""Deterministic synthetic traffic with labelled fraud patterns.

Patterns:
  legit        everyday spend, home country, stable device
  traveler     legit spend from abroad (the classic geo-rule false positive)
  card_testing a stolen card probed with tiny charges across many merchants
  takeover     an aged account hijacked: new device, foreign IP, big electronics orders
  account_farm one device opening throwaway accounts and buying crypto

Usage:
  python -m tripwire.simulate --url http://localhost:8000 --users 200 --hours 6
"""

from __future__ import annotations

import argparse
import random
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

COUNTRIES = ["CA", "US", "GB", "DE", "FR", "IN", "BR", "NG", "RO", "VN"]
EVERYDAY_MCC = ["5411", "5812", "5814", "5541", "5912", "5311", "4121", "5999"]
DOMAINS = ["gmail.com", "outlook.com", "yahoo.com", "icloud.com", "proton.me"]
DISPOSABLE = ["mailinator.com", "guerrillamail.com", "10minutemail.com"]


@dataclass
class Generated:
    txn: dict[str, Any]
    label: str  # fraud | legit
    pattern: str


@dataclass
class _User:
    idx: int
    card: str
    country: str
    bin: str
    account: str
    age_days: int
    email: str
    device: str
    ip: str


def _ip(rng: random.Random) -> str:
    return f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def generate(
    seed: int = 7,
    users: int = 200,
    hours: float = 6.0,
    end: datetime | None = None,
    fraud_scale: float = 1.0,
) -> list[Generated]:
    rng = random.Random(seed)
    end = end or datetime.now(UTC).replace(microsecond=0)
    start = end - timedelta(hours=hours)
    span = (end - start).total_seconds()
    out: list[Generated] = []
    counter = 0

    def at(offset: float) -> datetime:
        return start + timedelta(seconds=max(0.0, min(span, offset)))

    def txn(
        ts: datetime,
        u: _User,
        amount: float,
        merchant: str,
        mcc: str,
        channel: str,
        device: str | None,
        ip: str | None,
        ip_country: str | None,
        account: str | None = None,
        age_days: int | None = None,
        email: str | None = None,
    ) -> dict[str, Any]:
        nonlocal counter
        counter += 1
        body: dict[str, Any] = {
            "txn_id": f"t{seed}_{counter:06d}",
            "timestamp": ts.isoformat(),
            "amount": f"{amount:.2f}",
            "currency": "CAD" if u.country == "CA" else "USD",
            "merchant_id": merchant,
            "mcc": mcc,
            "channel": channel,
            "card": {"id": u.card, "country": u.country, "bin": u.bin},
            "account": {
                "id": account or u.account,
                "age_days": u.age_days if age_days is None else age_days,
                "email_domain": email or u.email,
            },
        }
        if device:
            body["device"] = {"id": device}
        if ip:
            body["ip"] = {"address": ip, "country": ip_country}
        return body

    population = [
        _User(
            i,
            f"card_{seed}_{i:04d}",
            rng.choice(["CA", "CA", "CA", "US", "US", "GB"]),
            str(rng.choice([411111, 454545, 520082, 555544, 601100])),
            f"acct_{seed}_{i:04d}",
            rng.randint(20, 2500),
            rng.choice(DOMAINS),
            f"dev_{seed}_{i:04d}",
            _ip(rng),
        )
        for i in range(users)
    ]
    merchants = [f"m_{i:03d}" for i in range(120)]

    # Legit everyday traffic (+ some travellers)
    for u in population:
        traveler = rng.random() < 0.08
        for _ in range(rng.randint(2, 9)):
            ts = at(rng.uniform(0, span))
            channel = rng.choice(["pos", "pos", "web", "app"])
            amount = round(min(2000.0, rng.lognormvariate(3.4, 0.9)), 2) + 0.5
            ip_country = u.country
            pattern = "legit"
            if traveler and channel != "pos":
                ip_country = rng.choice([c for c in COUNTRIES if c != u.country])
                pattern = "traveler"
            out.append(
                Generated(
                    txn(
                        ts,
                        u,
                        amount,
                        rng.choice(merchants),
                        rng.choice(EVERYDAY_MCC),
                        channel,
                        u.device,
                        u.ip,
                        ip_country,
                    ),
                    "legit",
                    pattern,
                )
            )

    def n(k: int) -> int:
        return max(1, round(k * fraud_scale * users / 200))

    # Card testing: tiny charges across many merchants within minutes
    for k in range(n(6)):
        victim = rng.choice(population)
        t0 = rng.uniform(0, span - 900)
        bot_device = f"bot_{seed}_{k}"
        bot_ip = _ip(rng)
        country = rng.choice(["RO", "VN", "NG", "BR"])
        for j in range(rng.randint(6, 12)):
            out.append(
                Generated(
                    txn(
                        at(t0 + j * rng.uniform(15, 50)),
                        victim,
                        rng.uniform(0.5, 4.99),
                        rng.choice(merchants),
                        "5999",
                        "web",
                        bot_device,
                        bot_ip,
                        country,
                    ),
                    "fraud",
                    "card_testing",
                )
            )

    # Account takeover: new device, foreign IP, high-value electronics
    for k in range(n(8)):
        victim = rng.choice(population)
        t0 = rng.uniform(0, span - 3600)
        dev = f"ato_{seed}_{k}"
        ip = _ip(rng)
        country = rng.choice([c for c in COUNTRIES if c != victim.country])
        for j in range(rng.randint(2, 4)):
            out.append(
                Generated(
                    txn(
                        at(t0 + j * rng.uniform(120, 900)),
                        victim,
                        rng.uniform(600, 1500),
                        f"m_elec_{rng.randint(1, 5)}",
                        "5732",
                        "web",
                        dev,
                        ip,
                        country,
                    ),
                    "fraud",
                    "takeover",
                )
            )

    # Account farm: one device, many brand-new disposable accounts buying crypto
    for k in range(n(4)):
        t0 = rng.uniform(0, span - 7200)
        dev = f"farm_{seed}_{k}"
        ip = _ip(rng)
        for a in range(rng.randint(3, 5)):
            mule = rng.choice(population)
            acct = f"farm_{seed}_{k}_{a}"
            out.append(
                Generated(
                    txn(
                        at(t0 + a * rng.uniform(300, 1200)),
                        mule,
                        rng.uniform(250, 800),
                        "m_crypto_1",
                        "6051",
                        "app",
                        dev,
                        ip,
                        mule.country,
                        account=acct,
                        age_days=rng.randint(0, 2),
                        email=rng.choice(DISPOSABLE),
                    ),
                    "fraud",
                    "account_farm",
                )
            )

    out.sort(key=lambda g: (g.txn["timestamp"], g.txn["txn_id"]))
    return out


def run(url: str, users: int, hours: float, seed: int, label_rate: float, api_key: str | None) -> int:
    import httpx

    headers = {"X-API-Key": api_key} if api_key else {}
    traffic = generate(seed=seed, users=users, hours=hours)
    rng = random.Random(seed + 1)
    actions: dict[str, int] = {}
    with httpx.Client(base_url=url, headers=headers, timeout=30) as client:
        for g in traffic:
            r = client.post("/v1/decisions", json=g.txn)
            if r.status_code != 200:
                print(f"decision failed {r.status_code}: {r.text}", file=sys.stderr)
                return 1
            a = r.json()["action"]
            actions[a] = actions.get(a, 0) + 1
        labeled = 0
        for g in traffic:
            # every fraud eventually charges back; a sample of legit is confirmed
            if g.label == "fraud" or rng.random() < label_rate:
                source = "chargeback" if g.label == "fraud" else "customer"
                client.post(
                    "/v1/labels",
                    json={
                        "txn_id": g.txn["txn_id"],
                        "label": g.label,
                        "source": source,
                        "labeled_by": "simulator",
                    },
                ).raise_for_status()
                labeled += 1
    fraud = sum(1 for g in traffic if g.label == "fraud")
    print(f"sent {len(traffic)} transactions ({fraud} fraud); decisions {actions}; labels {labeled}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default="http://localhost:8000")
    p.add_argument("--users", type=int, default=200)
    p.add_argument("--hours", type=float, default=6.0)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--label-rate", type=float, default=0.5, help="fraction of legit txns confirmed")
    p.add_argument("--api-key", default=None)
    a = p.parse_args(argv)
    return run(a.url, a.users, a.hours, a.seed, a.label_rate, a.api_key)


if __name__ == "__main__":
    raise SystemExit(main())
