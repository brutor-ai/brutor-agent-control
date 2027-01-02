# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Rate limits of the Control Plane: one limiter, held in Redis, atomic.

Every route a stranger can call over and over to gain something (a sign-in,
a second-step code, a client registration) and every route that hands out a
lot at once (an export) asks the limiter before it does any work. A request
over a limit is answered 429 with the coded refusal `rate_limited`, a
`Retry-After` header and `retry_after_seconds`, and the route does nothing.

The algorithm is GCRA (the generic cell rate algorithm): a limit of `count`
requests per `period` lets a burst of `count` through and then one request
every `period / count`. Each key holds one number, the moment its next
request would conform ("theoretical arrival time"), so a key costs one
Redis string and expires by itself once it is idle.

A limit names one or more scopes, and a request is counted against a key per
scope: the caller's address (`ip`), the tenant it acts on (`tenant`) and the
account it names or holds (`account`). All of a request's keys are decided in
ONE Lua script: either every key conforms and every one is charged, or none
is charged and the answer is the longest wait. Two replicas, or two threads
of one, therefore cannot both pass the last free slot, and a request refused
by its tenant's limit does not use up its address's.

The key holds a SHA-256 of the scope's value, never the value: a user name
or an address is not written to Redis.

Without Redis (`REDIS_URL` unset) or while Redis cannot be reached, the
limiter decides in this process, with the same algorithm, under a lock: the
limits then hold per process instead of per installation. Failing open would
remove the protection exactly when an attacker can make Redis slow; failing
closed would let a Redis outage lock every administrator out. The fall-back
is logged once per outage.
"""

from __future__ import annotations

import hashlib
import logging
import math
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from app.core.refusal import Refusal

log = logging.getLogger("brutor-rate-limit")

IP = "ip"
TENANT = "tenant"
ACCOUNT = "account"
SCOPES = (IP, TENANT, ACCOUNT)

KEY_PREFIX = "brutor:cp:rl"


@dataclass(frozen=True)
class Limit:
    """`count` requests per `period` seconds, per key of `scope`."""

    scope: str
    count: int
    period: float

    def __post_init__(self) -> None:
        if self.scope not in SCOPES:
            raise ValueError(f"unknown scope {self.scope!r}")
        if self.count < 1 or self.period <= 0:
            raise ValueError("a limit needs a count of at least 1 and a positive period")

    @property
    def interval_ms(self) -> int:
        return max(1, int(round(self.period * 1000 / self.count)))

    @property
    def tolerance_ms(self) -> int:
        return self.interval_ms * (self.count - 1)


@dataclass(frozen=True)
class Policy:
    """A named set of limits; a request is charged against each."""

    name: str
    limits: Tuple[Limit, ...]
    description: str


def _policy(name: str, description: str, *limits: Limit) -> Policy:
    return Policy(name=name, limits=tuple(limits), description=description)


MINUTE = 60.0
HOUR = 3600.0

#: Every policy, by name. The numbers are generous for a person and tight for
#: a script: an administrator signs in a few times a day.
POLICIES: Dict[str, Policy] = {
    p.name: p
    for p in (
        _policy(
            "admin_sign_in",
            "Password sign-in of an administrator (tenant or system), per address. The account "
            "itself is protected by the backoff and the proof of work of the sign-in, not by a "
            "limit a stranger could use up.",
            Limit(IP, 20, 5 * MINUTE),
        ),
        _policy(
            "admin_password_forgotten",
            "Asking for a link for a new password without being signed in (Cloud), per address and per "
            "tenant. Of its own, so that asking costs nobody a sign-in. How many mails an account gets is "
            "decided when the mail goes, where whoever asks does not see it.",
            Limit(IP, 10, 15 * MINUTE),
            Limit(TENANT, 200, 15 * MINUTE),
        ),
        _policy(
            "admin_second_step",
            "The second step of a sign-in (code, recovery code, enrolment), per address and per "
            "account: the caller has the password. Every wrong code also counts toward the "
            "account's proof of work, so each new try needs the password and the work again.",
            Limit(IP, 30, 5 * MINUTE),
            Limit(ACCOUNT, 5, 15 * MINUTE),
            Limit(ACCOUNT, 20, 24 * HOUR),
        ),
        _policy(
            "admin_passkey_question",
            "Asking what a browser is to be asked for a passkey, per address. The answer says nothing of "
            "anybody and writes nothing; an open sign-in page asks again every few minutes.",
            Limit(IP, 120, 5 * MINUTE),
        ),
        _policy(
            "admin_reauthentication",
            "A signed-in administrator proving a secret again (current password, current code), "
            "per account and per address.",
            Limit(ACCOUNT, 10, 15 * MINUTE),
            Limit(IP, 30, 5 * MINUTE),
        ),
        _policy(
            "address_test",
            "Asking what the outbound policy says of an address, per account: a name is looked up and "
            "nothing is connected to. Enough for a person who sets something up, and no way to go "
            "through a network.",
            Limit(ACCOUNT, 10, MINUTE),
            Limit(ACCOUNT, 60, HOUR),
        ),
        _policy(
            "device_authorization",
            "Starting a device sign-in (the CLI's `brutor login`), per address, as a password sign-in "
            "is limited.",
            Limit(IP, 20, 5 * MINUTE),
        ),
        _policy(
            "device_token",
            "A device sign-in's poll for its session, per address. Each request also keeps its own "
            "interval: a poll sooner than it is answered `slow_down` and the interval grows.",
            Limit(IP, 120, MINUTE),
        ),
        _policy(
            "device_user_code",
            "Looking up, approving or denying a device sign-in's user code in the Admin Console, per "
            "account and per address: a guessed code is answered as a wrong one, and few guesses are "
            "allowed.",
            Limit(ACCOUNT, 10, 15 * MINUTE),
            Limit(IP, 30, 15 * MINUTE),
        ),
        _policy(
            "admin_mfa_change",
            "Setting up, verifying, regenerating or resetting a second factor, per account.",
            Limit(ACCOUNT, 20, HOUR),
        ),
        _policy(
            "dcr_register",
            "Dynamic client registration, per address and per tenant.",
            Limit(IP, 10, HOUR),
            Limit(TENANT, 100, HOUR),
        ),
        _policy(
            "dcr_manage",
            "Reading, updating or deleting a registered client with its registration access "
            "token, per address.",
            Limit(IP, 60, MINUTE),
        ),
        _policy(
            "admin_export",
            "An export (audit trail, logs, users, metrics, documents), per account and per tenant.",
            Limit(ACCOUNT, 10, MINUTE),
            Limit(TENANT, 30, MINUTE),
        ),
        _policy(
            "csp_report",
            "A Content-Security-Policy violation report from a browser, per address. A page "
            "reports every violation it meets, so the number allows a burst at page load.",
            Limit(IP, 120, MINUTE),
        ),
        _policy(
            "admin_sensitive",
            "A read that decodes what the gateway keeps opaque (a run handle's principal and AI "
            "System), per account and per tenant. Each read is audited; the limit keeps a script "
            "from turning the route into a bulk decoder.",
            Limit(ACCOUNT, 30, MINUTE),
            Limit(TENANT, 120, MINUTE),
        ),
        _policy(
            "discovery_ingest",
            "A signed discovery submission (an event or a Scout batch), per address, before its "
            "body is read. The routes are unauthenticated until the signature is checked; a "
            "fleet of Scout devices behind one NAT address, each sending a batch every few "
            "seconds, stays under it.",
            Limit(IP, 1200, MINUTE),
        ),
        _policy(
            "discovery_ingest_key",
            "A signed discovery submission, per collector key, charged only once its signature "
            "has verified: nobody can use up a collector's budget by naming its key. Bounds what "
            "a leaked or runaway collector key can write.",
            Limit(ACCOUNT, 1200, MINUTE),
        ),
        _policy(
            "service_account_token",
            "Issuing a service account token, per account and per tenant.",
            Limit(ACCOUNT, 30, HOUR),
            Limit(TENANT, 100, HOUR),
        ),
    )
}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    retry_after_ms: int = 0

    @property
    def retry_after_seconds(self) -> int:
        return max(1, math.ceil(self.retry_after_ms / 1000)) if not self.allowed else 0


# Every key of one request in one script. KEYS: the keys; ARGV: for each key,
# its interval and its tolerance in milliseconds. Returns {allowed, wait_ms}.
_GCRA_LUA = """
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local new = {}
local wait = 0
for i, key in ipairs(KEYS) do
  local interval = tonumber(ARGV[2 * i - 1])
  local tolerance = tonumber(ARGV[2 * i])
  local tat = tonumber(redis.call('GET', key) or now)
  if tat < now then tat = now end
  local ahead = tat - now
  if ahead > tolerance then
    local w = ahead - tolerance
    if w > wait then wait = w end
  end
  new[i] = tat + interval
end
if wait > 0 then return {0, wait} end
for i, key in ipairs(KEYS) do
  redis.call('SET', key, new[i], 'PX', math.max(1, new[i] - now))
end
return {1, 0}
"""


def _monotonic_ms() -> float:
    return time.monotonic() * 1000


class _LocalStore:
    """The same algorithm in this process, for when there is no Redis.
    `clock` gives the time in milliseconds (monotonic; a test passes its own)."""

    def __init__(self, clock: Callable[[], float] = _monotonic_ms) -> None:
        self._lock = threading.Lock()
        self._tat: Dict[str, float] = {}
        self._clock = clock

    def decide(self, keyed: Sequence[Tuple[str, Limit]]) -> Decision:
        now = self._clock()
        with self._lock:
            wait = 0.0
            new: List[Tuple[str, float]] = []
            for key, limit in keyed:
                tat = max(self._tat.get(key, now), now)
                ahead = tat - now
                if ahead > limit.tolerance_ms:
                    wait = max(wait, ahead - limit.tolerance_ms)
                new.append((key, tat + limit.interval_ms))
            if wait > 0:
                return Decision(False, int(math.ceil(wait)))
            for key, tat in new:
                self._tat[key] = tat
            if len(self._tat) > 100_000:
                self._tat = {k: v for k, v in self._tat.items() if v > now}
            return Decision(True)

    def reset(self) -> None:
        with self._lock:
            self._tat.clear()


def scope_key(policy: str, scope: str, value: str) -> str:
    digest = hashlib.sha256(f"{scope}\x00{value}".encode("utf-8")).hexdigest()[:40]
    return f"{KEY_PREFIX}:{policy}:{scope}:{digest}"


class RateLimiter:
    """Decides requests against `POLICIES`; one per application."""

    def __init__(self, redis_client=None, policies: Optional[Mapping[str, Policy]] = None,
                 clock: Callable[[], float] = _monotonic_ms) -> None:
        """`clock`: the time in milliseconds of the per-process store (Redis
        keeps its own, the server's `TIME`)."""
        self._redis = redis_client
        self._script = None
        self._local = _LocalStore(clock)
        self._policies = dict(policies if policies is not None else POLICIES)
        self._degraded = False

    @classmethod
    def from_url(cls, url: Optional[str]) -> "RateLimiter":
        if not url:
            return cls(None)
        from app.services.redis_client import sync_from_url

        return cls(sync_from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5))

    @property
    def policies(self) -> Mapping[str, Policy]:
        return self._policies

    @property
    def redis(self):
        """The Redis client the limits are held in, or None."""
        return self._redis

    def check(self, policy_name: str, values: Mapping[str, Optional[str]]) -> Decision:
        """Charge one request of `policy_name`; `values` maps a scope to the
        value its key is made of. A scope whose value is missing is not
        charged (an unauthenticated request has no account yet)."""
        policy = self._policies[policy_name]
        keyed = [
            (scope_key(f"{policy.name}:{limit.count}/{int(limit.period)}", limit.scope, str(values[limit.scope])), limit)
            for limit in policy.limits
            if values.get(limit.scope)
        ]
        if not keyed:
            return Decision(True)
        if self._redis is not None:
            try:
                if self._script is None:
                    self._script = self._redis.register_script(_GCRA_LUA)
                args: List[int] = []
                for _, limit in keyed:
                    args += [limit.interval_ms, limit.tolerance_ms]
                allowed, wait = self._script(keys=[k for k, _ in keyed], args=args)
                if self._degraded:
                    self._degraded = False
                    log.info("Rate limits are held in Redis again")
                return Decision(bool(int(allowed)), int(wait))
            except Exception as error:  # noqa: BLE001 - any Redis failure falls back
                if not self._degraded:
                    self._degraded = True
                    log.warning(
                        "Redis cannot be reached for rate limits (%s); they hold per process until it can",
                        type(error).__name__,
                    )
        return self._local.decide(keyed)

    def reset_local(self) -> None:
        self._local.reset()


class RateLimited(Refusal):
    """429 `rate_limited`, with `Retry-After`."""

    def __init__(self, decision: Decision, policy: str) -> None:
        seconds = decision.retry_after_seconds
        super().__init__(
            429,
            "rate_limited",
            f"Too many requests. Try again in {seconds} second{'s' if seconds != 1 else ''}.",
            headers={"Retry-After": str(seconds)},
            retry_after_seconds=seconds,
            limit=policy,
        )


RESPONSES = {
    429: {
        "description": (
            "Too many requests: the coded refusal `rate_limited`, with `retry_after_seconds` and "
            "the `Retry-After` header"
        )
    }
}


_fallback_lock = threading.Lock()


def limiter_of(app) -> RateLimiter:
    """The application's limiter, made on first use from `REDIS_URL`."""
    limiter = getattr(app.state, "rate_limiter", None)
    if limiter is None:
        with _fallback_lock:
            limiter = getattr(app.state, "rate_limiter", None)
            if limiter is None:
                from app.env_vars import REDIS_URL

                try:
                    limiter = RateLimiter.from_url(REDIS_URL.exact())
                except Exception as error:  # noqa: BLE001 - a malformed URL: per process
                    log.warning("Rate limits hold per process: %s", type(error).__name__)
                    limiter = RateLimiter(None)
                app.state.rate_limiter = limiter
    return limiter


def enforce(request, policy: str, *, ip: Optional[str] = None, tenant: Optional[str] = None,
            account: Optional[str] = None) -> None:
    """Charge `request` against `policy`, or raise `RateLimited`. The address
    is the caller's (`client_ip`) unless given."""
    if ip is None:
        from app.middleware.trusted_proxies import client_ip

        ip = client_ip(request)
    decision = limiter_of(request.app).check(policy, {IP: ip, TENANT: tenant, ACCOUNT: account})
    if not decision.allowed:
        raise RateLimited(decision, policy)


def account_key(*parts: Optional[str]) -> str:
    """The value an account is keyed by: its parts joined, the name folded
    the way the database compares names (lower case, trimmed)."""
    return "\x1f".join((p or "").strip().lower() for p in parts)


def policies_of(names: Iterable[str]) -> List[Policy]:
    return [POLICIES[name] for name in names]
