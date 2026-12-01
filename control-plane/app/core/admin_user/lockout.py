# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What protects an administrator's account from guessing, without giving a
stranger a way to shut the administrator out.

An account used to lock for fifteen minutes after five wrong answers. Anyone
who could reach the sign-in form could therefore keep any administrator out
for good, the only one of a Community installation included. The lock is
gone; three things take its place.

* **A backoff per account and address.** From the `BACKOFF_FREE`-th
  consecutive wrong password sent from one address for one account, that
  address waits before its next try for that account: 1 s, 2 s, 4 s, ...
  up to `BACKOFF_MAX_SECONDS`. The administrator signing in from anywhere
  else does not wait.
* **A proof of work per account.** From the `POW_THRESHOLD`-th consecutive
  wrong answer for an account (from any address), every password sign-in of
  that account must carry a solved challenge: a nonce whose SHA-256 over the
  challenge has `difficulty_bits` leading zero bits. It costs the console a
  second or two, and a script that guesses the same for every guess. The
  difficulty grows with the count. The answer `428 proof_of_work_required`
  carries a fresh challenge; a challenge is signed, bound to the account,
  short-lived and good once.
* **Rate limits** (`app/middleware/rate_limit.py`): per address on the
  password step; per address and account on every step that follows it.

The count is kept per account NAME (the tenant and the user name as typed,
folded), for names that exist and names that do not alike, so that the
answers do not say which accounts exist. It lives where the rate limits do
(Redis, else this process) and is forgotten a day after the last wrong
answer, at a completed sign-in, and when an administrator clears it (the
`DELETE .../failed-sign-ins` routes). The administrator row's
`failed_login_attempts` mirrors it for the console; it decides nothing.

Nothing else locks an account either: an account is stopped by deactivating
it, which also refuses its open sessions.

What a refusal that did not look at the stored hash costs instead is one
bcrypt verification of the same work factor (`spend_one_verification`), so
the time does not tell an unknown name from a wrong password.
"""

from __future__ import annotations

import hashlib
import math
import secrets
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Dict, Mapping, Optional

import bcrypt

from app.core.refusal import Refusal

#: Consecutive wrong answers for an account after which a sign-in of it needs
#: a proof of work.
POW_THRESHOLD = 5
#: The difficulty at the threshold, one bit more for every `POW_STEP` further
#: wrong answers, at most `POW_MAX_BITS`.
POW_BASE_BITS = 18
POW_STEP = 5
POW_MAX_BITS = 22
#: How long a challenge can be answered.
POW_TTL_SECONDS = 300
#: Wrong passwords from one address for one account before that address waits.
BACKOFF_FREE = 3
BACKOFF_MAX_SECONDS = 900
#: How long a count outlives the last wrong answer.
MEMORY_SECONDS = 24 * 3600

ALGORITHM = "sha256-leading-zero-bits"

_PREFIX = "brutor:cp:signin"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:40]


def account_name(principal: str, tenant_id: Optional[str], username: str) -> str:
    """The name an account's count is kept under: the principal, the tenant
    as typed (empty when none was) and the user name, folded."""
    return "\x1f".join((principal, (tenant_id or "").strip().lower(), (username or "").strip().lower()))


def names_of(principal: str, tenant_id: Optional[str], username: str):
    """Every name the count of one administrator can be kept under: with its
    tenant, and without (a sign-in that left the tenant out)."""
    return (account_name(principal, tenant_id, username), account_name(principal, None, username))


def required_bits(failures: int) -> int:
    """The difficulty a sign-in after `failures` wrong answers must prove; 0
    below the threshold."""
    if failures < POW_THRESHOLD:
        return 0
    return min(POW_MAX_BITS, POW_BASE_BITS + (failures - POW_THRESHOLD) // POW_STEP)


def backoff_seconds(failures_from_address: int) -> int:
    """How long an address waits after this many consecutive wrong passwords
    for one account."""
    if failures_from_address < BACKOFF_FREE:
        return 0
    return min(BACKOFF_MAX_SECONDS, 2 ** (failures_from_address - BACKOFF_FREE))


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        return bits + (8 - byte.bit_length())
    return bits


def solve(challenge: str, bits: int) -> str:
    """A nonce that answers `challenge` at `bits` (for tests and scripts; the
    console has its own)."""
    n = 0
    while True:
        nonce = format(n, "x")
        if leading_zero_bits(hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()) >= bits:
            return nonce
        n += 1


class ProofOfWorkRequired(Refusal):
    """428 `proof_of_work_required`, with the challenge to answer."""

    def __init__(self, challenge: str, bits: int, expires_at: int) -> None:
        super().__init__(
            428,
            "proof_of_work_required",
            (
                "This account has had too many failed sign-ins. Sign in again with the answer to "
                "the challenge (`proof_of_work`)."
            ),
            challenge=challenge,
            difficulty_bits=bits,
            algorithm=ALGORITHM,
            expires_at=expires_at,
        )


class SignInBackoff(Refusal):
    """429 `sign_in_backoff`: this address must wait before its next try for
    this account."""

    def __init__(self, seconds: int) -> None:
        super().__init__(
            429,
            "sign_in_backoff",
            f"Too many failed sign-ins from this address for this account. Try again in {seconds} s.",
            headers={"Retry-After": str(seconds)},
            retry_after_seconds=seconds,
        )


RESPONSES: Dict[int | str, Dict[str, Any]] = {
    428: {
        "description": (
            "`proof_of_work_required`: the account has had too many failed sign-ins; send the "
            "request again with `proof_of_work` answering `challenge` at `difficulty_bits`"
        )
    },
    429: {
        "description": (
            "`rate_limited` (too many requests from this address) or `sign_in_backoff` (too many "
            "wrong passwords from this address for this account), with `Retry-After`"
        )
    },
}


class _Local:
    """The counts in this process, when there is no Redis."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.values: Dict[str, tuple] = {}

    def get(self, key: str) -> Optional[str]:
        with self.lock:
            hit = self.values.get(key)
            if hit is None or hit[1] < time.monotonic():
                self.values.pop(key, None)
                return None
            return hit[0]

    def incr(self, key: str, ttl: int) -> int:
        with self.lock:
            hit = self.values.get(key)
            value = (int(hit[0]) if hit and hit[1] >= time.monotonic() else 0) + 1
            self.values[key] = (str(value), time.monotonic() + ttl)
            return value

    def set(self, key: str, value: str, ttl: float, nx: bool = False) -> bool:
        with self.lock:
            hit = self.values.get(key)
            if nx and hit is not None and hit[1] >= time.monotonic():
                return False
            self.values[key] = (value, time.monotonic() + ttl)
            return True

    def delete(self, *keys: str) -> None:
        with self.lock:
            for key in keys:
                self.values.pop(key, None)


#: The `type` of a proof-of-work challenge, which the sign-in issuer signs.
POW_CHALLENGE_TYPE = "proof_of_work"


@dataclass
class SignInGuard:
    """The counts of one installation: in `redis` when there is one."""

    redis: Any = None
    local: _Local = field(default_factory=_Local)

    # -- storage: Redis, or this process when Redis is away ----------------

    def _get(self, key: str) -> Optional[str]:
        if self.redis is not None:
            try:
                value = self.redis.get(key)
                return value.decode() if isinstance(value, bytes) else value
            except Exception:  # noqa: BLE001 - Redis away: this process
                pass
        return self.local.get(key)

    def _incr(self, key: str, ttl: int) -> int:
        if self.redis is not None:
            try:
                pipe = self.redis.pipeline()
                pipe.incr(key)
                pipe.expire(key, ttl)
                return int(pipe.execute()[0])
            except Exception:  # noqa: BLE001
                pass
        return self.local.incr(key, ttl)

    def _set(self, key: str, value: str, ttl: float, nx: bool = False) -> bool:
        if self.redis is not None:
            try:
                return bool(self.redis.set(key, value, px=max(1, int(ttl * 1000)), nx=nx))
            except Exception:  # noqa: BLE001
                pass
        return self.local.set(key, value, ttl, nx=nx)

    def _delete(self, *keys: str) -> None:
        if self.redis is not None:
            try:
                self.redis.delete(*keys)
            except Exception:  # noqa: BLE001
                pass
        self.local.delete(*keys)

    @staticmethod
    def _keys(account: str, ip: Optional[str]):
        a = _digest(account)
        return (
            f"{_PREFIX}:fail:{a}",
            f"{_PREFIX}:addr:{a}:{_digest(ip or '')}",
            f"{_PREFIX}:wait:{a}:{_digest(ip or '')}",
        )

    # -- the questions a sign-in asks ---------------------------------------

    def failures(self, account: str) -> int:
        return int(self._get(self._keys(account, None)[0]) or 0)

    def before_password(self, db, account: str, ip: Optional[str], proof: Optional[Mapping[str, Any]]) -> None:
        """Refuse a password try that must wait (`SignInBackoff`) or must carry
        a proof of work and does not carry a good one (`ProofOfWorkRequired`).
        Neither answer looks at the account itself. `db` reads the sign-in
        issuer's keys, which sign and verify the challenge."""
        _, _, wait_key = self._keys(account, ip)
        wait_until = self._get(wait_key)
        if wait_until is not None:
            remaining = float(wait_until) - time.time()
            if remaining > 0:
                raise SignInBackoff(max(1, math.ceil(remaining)))
        bits = required_bits(self.failures(account))
        if bits and not self._proof_holds(db, account, proof, bits):
            raise self.challenge(db, account, bits)

    def challenge(self, db, account: str, bits: int) -> ProofOfWorkRequired:
        """A fresh challenge for `account` at `bits`: a token of the sign-in
        issuer (`app/services/issuer_keys.py`), bound to the account, living
        `POW_TTL_SECONDS`."""
        from datetime import timedelta

        from app.services import issuer_keys

        token = issuer_keys.sign(
            db, issuer_keys.SIGN_IN,
            {"type": POW_CHALLENGE_TYPE, "a": _digest(account), "b": bits, "n": secrets.token_hex(12)},
            timedelta(seconds=POW_TTL_SECONDS),
        )
        return ProofOfWorkRequired(token, bits, int(time.time()) + POW_TTL_SECONDS)

    def _proof_holds(self, db, account: str, proof: Optional[Mapping[str, Any]], bits: int) -> bool:
        from app.services import issuer_keys

        if not isinstance(proof, Mapping):
            return False
        challenge, nonce = proof.get("challenge"), proof.get("nonce")
        if not isinstance(challenge, str) or not isinstance(nonce, str) or len(nonce) > 64:
            return False
        try:
            claims = issuer_keys.verify(db, issuer_keys.SIGN_IN, challenge)
        except issuer_keys.InvalidToken:
            return False
        if claims.get("type") != POW_CHALLENGE_TYPE or claims.get("a") != _digest(account):
            return False
        # A challenge issued at a lower difficulty than the count now asks is
        # not enough; the refusal carries a new one.
        difficulty = claims.get("b")
        if not isinstance(difficulty, int) or difficulty < bits:
            return False
        digest = hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()
        if leading_zero_bits(digest) < difficulty:
            return False
        # Good once.
        return self._set(f"{_PREFIX}:pow:{_digest(challenge)}", "1", POW_TTL_SECONDS + 5, nx=True)

    def failed(self, account: str, ip: Optional[str]) -> int:
        """Count a wrong answer for `account` from `ip`; returns the account's
        count."""
        fail_key, addr_key, wait_key = self._keys(account, ip)
        count = self._incr(fail_key, MEMORY_SECONDS)
        if ip is not None:
            from_address = self._incr(addr_key, MEMORY_SECONDS)
            wait = backoff_seconds(from_address)
            if wait:
                self._set(wait_key, str(time.time() + wait), wait)
        return count

    def succeeded(self, *accounts: str, ip: Optional[str] = None) -> None:
        """A completed sign-in from `ip`: the account's count and that
        address's backoff are forgotten. Without an address (an administrator
        clearing the count), every address's backoff for the account is."""
        for account in accounts:
            fail_key, addr_key, wait_key = self._keys(account, ip)
            if ip is not None:
                self._delete(fail_key, addr_key, wait_key)
                continue
            a = _digest(account)
            self._delete(fail_key, *self._matching(f"{_PREFIX}:addr:{a}:"), *self._matching(f"{_PREFIX}:wait:{a}:"))

    def _matching(self, prefix: str):
        keys = []
        if self.redis is not None:
            try:
                keys += [k.decode() if isinstance(k, bytes) else k for k in self.redis.scan_iter(match=prefix + "*", count=500)]
            except Exception:  # noqa: BLE001
                pass
        with self.local.lock:
            keys += [k for k in self.local.values if k.startswith(prefix)]
        return keys


def guard_of(app) -> SignInGuard:
    """The installation's guard: in the Redis the rate limits are held in."""
    from app.middleware.rate_limit import limiter_of

    guard = getattr(app.state, "sign_in_guard", None)
    if guard is None:
        guard = SignInGuard(limiter_of(app).redis)
        app.state.sign_in_guard = guard
    return guard


# -- The administrator row --------------------------------------------------


def clear(row: Any) -> None:
    """A clean slate on the row: after a completed sign-in, or an
    administrator clearing the failed sign-ins."""
    row.failed_login_attempts = 0


def count_failure(row: Any, db) -> int:
    """Mirror one wrong answer on the row's `failed_login_attempts` and
    COMMIT (the route then refuses by raising, which rolls its own session
    back). Incremented in the database, so parallel guesses all count."""
    model = type(row)
    db.flush()
    row.failed_login_attempts = model.failed_login_attempts + 1
    db.flush()
    db.refresh(row, ["failed_login_attempts"])
    db.commit()
    return row.failed_login_attempts


@lru_cache(maxsize=1)
def _placeholder_hash() -> bytes:
    return bcrypt.hashpw(b"no account has this password", bcrypt.gensalt())


def spend_one_verification(password: str) -> None:
    """What a sign-in that will be refused without looking at a stored hash
    (unknown user, deactivated account) costs instead: one bcrypt
    verification of the same work factor, so the refusal takes as long as a
    wrong password does and the time says nothing about the account."""
    try:
        bcrypt.checkpw(password.encode("utf-8"), _placeholder_hash())
    except Exception:  # noqa: BLE001 — the result is never used
        pass
