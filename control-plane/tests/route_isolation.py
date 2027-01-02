# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Asking every route of the application about another tenant's objects: the
machinery of `tests/test_route_tenant_isolation_sweep.py`.

* `routes_of(app)`: the operations the running application serves, from its
  own router, with everything a request can name (`Slot`): each path
  parameter, each query parameter and each field of the body, nested ones
  included.
* `Sweep`: the real application of the edition under test over a database
  with two tenants (`tests/two_tenant_world.py`). `ask` sends one request as
  one of A's credentials and answers what came back, which statements carried
  the value under test to the database, and what the request changed there;
  then it puts the database back.
* `cases_of(route)`: the requests that name another tenant's object, one per
  slot and one with every path parameter at once. The rest of the request
  names A's own objects, so that the value under test is all that is wrong.

What a route needs in its body beyond what its schema says is in `BODIES`.
Nothing here lists the routes.
"""

from __future__ import annotations

import copy
import os
import re
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

import sqlalchemy as sa
from sqlalchemy import event

from app.database import Base
from tests.route_isolation_requests import (
    CONSOLE,
    ANOTHER_SERVICES, ANSWERS_500, BODIES, CREDENTIALS, FILE, IN_PATHS, KNOWN, NAMES_NO_OBJECT, ON_POSTGRES, PUBLIC,
    QUERIES, SLOT_BODIES, STATES, WRITTEN_AS,
)
from tests.two_tenant_world import A, B, NOBODY, Person, fill, in_time, marks_in

Key = Tuple[str, str]  # (method, path)
UNKNOWN_TENANT = NOBODY.tenant

# ---------------------------------------------------------------------------
# Routes and what a request to them can name
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Slot:
    """One place of a request that carries a value: `where` is `path`,
    `query` or `body`; `at` is the field's place in the body."""

    where: str
    name: str
    at: Tuple[str, ...] = ()
    integer: bool = False

    def __str__(self) -> str:
        return f"{self.where}:{'.'.join(self.at) or self.name}"

    @property
    def names_an_id(self) -> bool:
        return self.where == "path" or bool(_ID.search(self.name))

    @property
    def names_a_tenant(self) -> bool:
        return self.name in _TENANT_SLOTS

    def value(self, person: Person) -> Any:
        if self.name in _TENANT_SLOTS:
            return person.tenant
        if self.name in WRITTEN_AS:
            return WRITTEN_AS[self.name][person.letter]
        return person.number if self.integer else person.key


_ID = re.compile(r"(^|_)(id|ids|uuid|ref|refs)$")
_TENANT_SLOTS = {"tenant_id", "global_key_allowed_target_tenants"}


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    operation: Dict[str, Any] = field(hash=False, compare=False)
    schemas: Dict[str, Any] = field(hash=False, compare=False)

    @property
    def key(self) -> Key:
        return self.method, self.path

    def __str__(self) -> str:
        return f"{self.method} {self.path}"

    # -- slots -----------------------------------------------------------
    @property
    def path_slots(self) -> List[Slot]:
        kinds = {p["name"]: p.get("schema", {}) for p in self.operation.get("parameters", []) if p["in"] == "path"}
        return [
            Slot("path", name, integer=self._is_integer(kinds.get(name, {})))
            for name in re.findall(r"\{(\w+)(?::\w+)?\}", self.path)
        ]

    @property
    def query_slots(self) -> List[Slot]:
        out = []
        for p in self.operation.get("parameters", []):
            if p["in"] != "query":
                continue
            integer = self._is_integer(p.get("schema", {}))
            if integer and not _ID.search(p["name"]):
                continue
            if self._free_text(p.get("schema", {})) or integer:
                out.append(Slot("query", p["name"], integer=integer))
        return out

    @property
    def body_slots(self) -> List[Slot]:
        schema = self.body_schema
        return [] if schema is None else sorted(set(self._leaves(schema)), key=str)

    @property
    def slots(self) -> List[Slot]:
        return [*self.path_slots, *self.query_slots, *self.body_slots]

    # -- schema ----------------------------------------------------------
    @property
    def media(self) -> Optional[str]:
        return next(iter((self.operation.get("requestBody") or {}).get("content", {})), None)

    @property
    def body_schema(self) -> Optional[Dict[str, Any]]:
        return self.operation["requestBody"]["content"][self.media].get("schema", {}) if self.media else None

    def _resolved(self, schema: Dict[str, Any]) -> Dict[str, Any]:
        while "$ref" in schema:
            schema = self.schemas[schema["$ref"].split("/")[-1]]
        return schema

    def _options(self, schema: Dict[str, Any]) -> List[Dict[str, Any]]:
        schema = self._resolved(schema)
        options = schema.get("anyOf") or schema.get("oneOf") or schema.get("allOf")
        if not options:
            return [schema]
        return [o for option in options for o in self._options(option)]

    def _is_integer(self, schema: Dict[str, Any]) -> bool:
        return any(o.get("type") == "integer" for o in self._options(schema))

    def _free_text(self, schema: Dict[str, Any]) -> bool:
        for o in self._options(schema):
            if o.get("type") == "array":
                if self._free_text(o.get("items", {})):
                    return True
            elif o.get("type") == "string" and not ({"enum", "const"} & set(o)) and \
                    o.get("format") not in ("date", "date-time", "binary"):
                return True
        return False

    def _leaves(self, schema: Dict[str, Any], at: Tuple[str, ...] = (), seen: Tuple[str, ...] = ()) -> Iterator[Slot]:
        if "$ref" in schema:
            name = schema["$ref"].split("/")[-1]
            if name in seen:
                return
            seen = (*seen, name)
            schema = self.schemas[name]
        for option in schema.get("anyOf", []) + schema.get("oneOf", []) + schema.get("allOf", []):
            yield from self._leaves(option, at, seen)
        for name, child in schema.get("properties", {}).items():
            yield from self._leaves(child, (*at, name), seen)
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict) and "properties" not in schema:
            yield from self._leaves(extra, (*at, "{}"), seen)
        name = next((part for part in reversed(at) if part not in ("[]", "{}")), "")
        if schema.get("type") == "array":
            yield from self._leaves(schema.get("items", {}), (*at, "[]"), seen)
        elif schema.get("type") == "string" and not ({"enum", "const"} & set(schema)):
            if schema.get("format") not in ("date", "date-time", "binary"):
                yield Slot("body", name, at)
        elif schema.get("type") == "integer" and _ID.search(name):
            yield Slot("body", name, at, integer=True)

    # -- a body of A's own -------------------------------------------------
    def sample(self, schema: Dict[str, Any], name: str = "", depth: int = 0) -> Any:
        """The least value the schema accepts, naming A's own objects."""
        schema = self._resolved(schema)
        if "const" in schema:
            return schema["const"]
        if schema.get("enum"):
            return schema["enum"][0]
        for word in ("anyOf", "oneOf"):
            if schema.get(word):
                options = [o for o in schema[word] if self._resolved(o).get("type") != "null"]
                return self.sample(options[0], name, depth) if options else None
        if schema.get("allOf"):
            return self.sample(schema["allOf"][0], name, depth)
        kind = schema.get("type")
        if kind == "object" or "properties" in schema:
            wanted = schema.get("required", [])
            return {n: self.sample(schema["properties"][n], n, depth + 1) for n in wanted if n in schema["properties"]}
        if kind == "array":
            return [self.sample(schema.get("items", {}), name, depth + 1) for _ in range(schema.get("minItems", 0))]
        if kind == "integer":
            if _ID.search(name):
                return A.number
            return int(max(1, schema.get("minimum", schema.get("exclusiveMinimum", 0) + 1)))
        if kind == "number":
            return max(1, schema.get("minimum", 1))
        if kind == "boolean":
            return False
        if kind == "string" or kind is None:
            return self._sample_text(schema, name, depth)
        return None

    def _sample_text(self, schema: Dict[str, Any], name: str, depth: int) -> str:
        if schema.get("format") == "date-time":
            return in_time(days=1 if re.search(r"(expire|end|until|to)", name) else -1).isoformat()
        if schema.get("format") == "date":
            return in_time().date().isoformat()
        if name in _TENANT_SLOTS:
            return A.tenant
        if re.search(r"(url|uri|endpoint)$", name):
            return "https://sweep.example/path"
        if "email" in name:
            return "sweep-new@t1.example"
        if name in ("name", "slug", "key", "username") or (depth == 1 and name == "id"):
            return "sweep-new"
        if _ID.search(name):
            return A.key
        text = "a new value of the sweep, long enough for a reason"
        if schema.get("format") == "binary" or schema.get("contentMediaType"):
            return FILE
        if schema.get("pattern"):
            text = "sweep-new"
        return text[: schema.get("maxLength", 10_000)].strip()

    def base_body(self, slot: Optional[Slot] = None) -> Any:
        if self.media is None:
            return None
        body = self.sample(self.body_schema or {})
        for more in (BODIES.get(self.key), SLOT_BODIES.get((*self.key, str(slot)))):
            if more is not None:
                more = more() if callable(more) else more
                body = {**body, **copy.deepcopy(more)} if isinstance(body, dict) else copy.deepcopy(more)
        return body

    def body_with(self, slot: Slot, value: Any) -> Any:
        body = self.base_body(slot)
        if not isinstance(body, (dict, list)):
            return value
        schema, here = self.body_schema or {}, body
        parts = list(slot.at)
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            schema = self._into(schema, part)
            following = parts[i + 1] if not last else None
            child: Any = value if last else self._container(schema, following)
            if part == "[]":
                if here and not last and type(here[0]) is type(child):
                    child = here[0]
                here[:] = [child]
            elif part == "{}":
                here.clear()
                here["sweep"] = child
            else:
                old = here.get(part)
                if not last and old is not None and type(old) is type(child):
                    child = old
                here[part] = child
            here = child
        return body

    def _into(self, schema: Dict[str, Any], part: str) -> Dict[str, Any]:
        for option in self._options(schema):
            if part == "[]" and option.get("type") == "array":
                return option.get("items", {})
            if part == "{}" and isinstance(option.get("additionalProperties"), dict):
                return option["additionalProperties"]
            if part in option.get("properties", {}):
                return option["properties"][part]
        raise KeyError(part)

    def _container(self, schema: Dict[str, Any], following: Optional[str]) -> Any:
        if following == "[]":
            return []
        for option in self._options(schema):
            if following == "{}" or following in option.get("properties", {}):
                made = self.sample(option)
                return made if isinstance(made, dict) else {}
        return {}


def join_the_enterprise_entries():
    """The Enterprise Edition's half of the requests, in an Enterprise run
    (`enterprise/tests/route_isolation_enterprise.py`); joined to this
    module's on first use."""
    from tests import app_factory

    if app_factory.edition_under_test() != app_factory.ENTERPRISE:
        return None
    app_factory.enterprise_path()
    import route_isolation_enterprise as enterprise

    for ours, theirs in ((BODIES, enterprise.BODIES), (SLOT_BODIES, enterprise.SLOT_BODIES),
                         (QUERIES, enterprise.QUERIES), (STATES, enterprise.STATES),
                         (IN_PATHS, enterprise.IN_PATHS), (NAMES_NO_OBJECT, enterprise.NAMES_NO_OBJECT),
                         (PUBLIC, enterprise.PUBLIC), (ANOTHER_SERVICES, enterprise.ANOTHER_SERVICES),
                         (ANSWERS_500, enterprise.ANSWERS_500), (CREDENTIALS, enterprise.CREDENTIALS), (ON_POSTGRES, enterprise.ON_POSTGRES),
                         (KNOWN, enterprise.KNOWN)):
        ours.update(theirs)
    return enterprise


def routes_of(app) -> List[Route]:
    """Every operation the application serves, read from its router. The
    router is compared with its description, so that a route left out of the
    description is swept too."""
    document = app.openapi()
    schemas = document.get("components", {}).get("schemas", {})
    described = {
        (method.upper(), path): operation
        for path, item in document["paths"].items()
        for method, operation in item.items()
    }
    served = {
        (method, re.sub(r"\{(\w+):\w+\}", r"{\1}", path)): path
        for method, path in served_operations(app)
    }
    return [
        Route(method, path, described.get((method, path), {}), schemas)
        for method, path in sorted(set(described) | set(served))
    ]


def asks_for_the_operator(app, route: Route) -> bool:
    """Whether the route's own dependencies ask for who operates the
    installation, which in an edition with one tenant is its administrator."""
    from app.core.admin_user.dependencies import require_installation_operator, require_platform_admin

    def calls(dependant) -> Iterator[Any]:
        yield dependant.call
        for child in dependant.dependencies:
            yield from calls(child)

    from tests.admin_route_walk import every_route

    return any(
        {require_installation_operator, require_platform_admin} & set(calls(served.dependant))
        for path, served in every_route(app)
        if path == route.path and route.method in served.methods
    )


def served_operations(app) -> Iterator[Tuple[str, str]]:
    from tests.admin_route_walk import every_route

    for path, route in every_route(app):
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            yield method, path


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Request:
    route: Route = field(compare=False)
    path: Dict[str, Any] = field(compare=False)
    query: Dict[str, Any] = field(compare=False)
    body: Any = field(compare=False)


@dataclass(frozen=True)
class Case:
    """One way to name another tenant's object: which slots carry it."""

    route: Route
    slots: Tuple[Slot, ...]

    def __str__(self) -> str:
        return f"{self.route} [{', '.join(map(str, self.slots))}]"

    def request(self, person: Person) -> Request:
        return request_to(self.route, {slot: slot.value(person) for slot in self.slots})


def request_to(route: Route, values: Optional[Dict[Slot, Any]] = None) -> Request:
    """The request of A about A's own objects, with `values` in their slots."""
    values = values or {}
    path = {
        slot.name: values.get(slot, IN_PATHS.get((route.path, slot.name), IN_PATHS.get(slot.name, slot.value(A))))
        for slot in route.path_slots
    }
    query: Dict[str, Any] = {}
    for p in route.operation.get("parameters", []):
        if p["in"] == "query" and p.get("required"):
            query[p["name"]] = route.sample(p.get("schema", {}), p["name"], 2)
    query.update({name: value() if callable(value) else value for name, value in QUERIES.get(route.key, {}).items()})
    body = route.base_body()
    for slot, value in values.items():
        if slot.where == "query":
            query[slot.name] = value
        elif slot.where == "body":
            body = route.body_with(slot, value)
    return Request(route, path, query, body)


def cases_of(route: Route) -> List[Case]:
    paths = route.path_slots
    cases = [Case(route, (slot,)) for slot in route.slots]
    if len(paths) > 1:
        cases.append(Case(route, tuple(paths)))
    return cases


# ---------------------------------------------------------------------------
# Answers
# ---------------------------------------------------------------------------

_VOLATILE = [
    # Secrets made for the request, and the plan's signature: first, because random letters can look like any of the rest.
    (re.compile(r"\b(?:sk_brutor_api|brutor_int|bsa|bdc|bdcr)_[\w-]+"), "<secret>"),
    (re.compile(r"\bboot-[0-9a-f]+\.[\w-]+"), "<signature>"),
    (re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?"), "<time>"),
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), "<uuid>"),
    (re.compile(r"\b[0-9A-HJKMNP-TV-Z]{26}\b", re.IGNORECASE), "<ulid>"),
    (re.compile(r"(\"(?:client_secret|registration_access_token|token)\": ?\")[^\"]+"), r"\1<secret>"),
    (re.compile(r"\b1[0-9]{9}\b"), "<seconds>"),
    (re.compile(r"\b[A-Z]{4}-[A-Z]{4}\b"), "<code>"),
    (re.compile(r"\b[0-9a-f]{12,64}\b"), "<hex>"),
    (re.compile(r"(\"[a-z_]*(?:ms|seconds|age|uptime|elapsed)\": ?)[0-9.e-]+"), r"\1<n>"),
]


def _same(text: str) -> str:
    """`text` without what differs between two requests that were answered alike."""
    for pattern, word in _VOLATILE:
        text = pattern.sub(word, text)
    for person in (A, B, NOBODY):
        for spelling in WRITTEN_AS.values():
            text = text.replace(f"'{spelling[person.letter]}'", "<id>").replace(f'"{spelling[person.letter]}"', "<id>")
        text = text.replace(person.key.title(), "<id>").replace(person.key, "<id>")
        text = re.sub(rf"(?<!\d){person.number}(?!\d)", "<number>", text)
        text = re.sub(rf"\b{person.tenant}\b", "<tenant>", text)
    return text


@dataclass
class Answer:
    status: int
    text: str
    headers: Dict[str, str]
    looked_up: Set[str]  # the tables a statement asked with the value under test
    touched_b: List[str]  # what the request changed among B's objects
    mentions: Set[str]  # tables of A in which the request wrote the value under test

    @property
    def alike(self) -> Tuple[int, str]:
        return self.status, _same(self.text)


_WRITE = re.compile(r'\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+"?(\w+)"?', re.IGNORECASE)
_DELETE = re.compile(r'\bDELETE\s+FROM\s+"?(\w+)"?', re.IGNORECASE)
_READ = re.compile(r'\b(?:FROM|JOIN|UPDATE)\s+"?(\w+)"?', re.IGNORECASE)
# Where the caller's own trail repeats what the caller asked for.
_TRAILS = {"tenant_admin_audit_logs", "system_operation_log", "system_admin_audit_logs"}


class no_processes:
    """Refuse every child process while the sweep asks. `no_network` closes
    the sockets of this process only: a route that builds an image from a
    repository runs `git clone`, which would ask the repository's host, with
    the credentials of whoever runs the suite."""

    def __enter__(self):
        self._init = subprocess.Popen.__init__

        def refuse(_self, args, *_a, **_k):
            raise FileNotFoundError(f"the isolation sweep starts no process: {args!r}")

        subprocess.Popen.__init__ = refuse
        return self

    def __exit__(self, *exc):
        subprocess.Popen.__init__ = self._init
        return False


class Sweep:
    """The application of the edition under test and its two tenants."""

    def __init__(self, app, database_url: Optional[str] = None) -> None:
        from app import database
        from fastapi.testclient import TestClient

        from tests.admin_endpoint_harness import build_admin_harness
        from tests.principal_matrix import unlimited_limiter

        self.h = build_admin_harness([], logger_name="isolation-sweep", database_url=database_url)
        self.engine = self.h.engine
        self.app = app
        self._limiter = getattr(app.state, "rate_limiter", None)
        app.state.rate_limiter = unlimited_limiter()
        self._overrides, app.dependency_overrides = app.dependency_overrides, {}
        # Every session of the process is on the sweep's database: a request's
        # (`get_db`) and one a middleware or a service opens for itself.
        self._local, self._bind = database.SessionLocal, database.SessionLocal.kw["bind"]
        self._local.configure(bind=self.engine)
        self._own_app, self.h.app = self.h.app, self.app
        self.h.client = self.client = TestClient(
            self.app, raise_server_exceptions=False, client=("127.0.0.1", 50000)
        )
        self.h.seed(fill)
        self.h.seed(_every_feature)
        # A route that drives the host's Docker daemon answers with the driver on.
        enterprise = join_the_enterprise_entries()
        settings = {"BRUTOR_MCP_DEPLOY_DRIVER": "docker", "BRUTOR_CORS_ORIGINS": CONSOLE, **(enterprise.SETTINGS if enterprise else {})}
        self._environment = {name: os.environ.get(name) for name in settings}
        os.environ.update(settings)
        self._daemon = lambda: None
        self._empty_the_daemon = lambda: None
        if enterprise is not None:
            enterprise.prepare(self)
            self._daemon = lambda: enterprise.daemon(self.app)
            self._empty_the_daemon = lambda: enterprise.empty(enterprise.daemon(self.app))
        self.credentials = self._credentials()
        self.log: List[Tuple[str, str]] = []
        # The answers about the route asked last: its two tests ask the same.
        self._route: Optional[Route] = None
        self._answers: Dict[Any, Answer] = {}
        event.listen(self.engine, "before_cursor_execute", self._record)
        self._tables = {t.name: t for t in Base.metadata.sorted_tables}
        self._cascades = _cascades()
        self._freeze()

    def close(self) -> None:
        event.remove(self.engine, "before_cursor_execute", self._record)
        self._local.configure(bind=self._bind)
        self.app.dependency_overrides = self._overrides
        self.app.state.rate_limiter = self._limiter
        self._empty_the_daemon()
        self._thaw()
        for name, value in self._environment.items():
            os.environ.pop(name) if value is None else os.environ.__setitem__(name, value)
        # The harness closes what it opened, and not the application it was lent.
        self.h.app = self._own_app
        self.h.close()

    # -- callers -----------------------------------------------------------
    def _credentials(self) -> Dict[str, Dict[str, str]]:
        from tests.cli_session_harness import cli_headers

        admin = self.h.headers(A.tenant)
        out = {
            "administrator": admin,
            "administrator naming B in X-Tenant-ID": {**admin, "X-Tenant-ID": B.tenant},
            "service account": {"Authorization": f"Bearer {_service_account(self.h)}"},
            "CLI session": cli_headers(self.h),
        }
        return out

    def _headers(self, route: Route, credential: str, headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        if headers is not None:
            return headers
        own = CREDENTIALS.get(route.key)
        if own is None:
            return self.credentials[credential]
        return {**self.credentials[credential], **own}

    # -- the database ------------------------------------------------------
    def _record(self, _conn, _cursor, statement, parameters, _context, _many) -> None:
        self.log.append((statement, repr(parameters)))

    def _freeze(self) -> None:
        self.rows = {name: self._rows(name) for name in self._tables}
        # What a trigger of a table writes elsewhere, which no statement of the
        # application says.
        self._triggered: Dict[str, Set[str]] = {}
        if self.engine.dialect.name == "sqlite":
            import sqlite3

            self._copy = sqlite3.connect(":memory:", check_same_thread=False)
            raw = self.engine.raw_connection()
            raw.driver_connection.backup(self._copy)
            raw.close()
            return
        with self.engine.begin() as c:
            c.execute(sa.text("CREATE SCHEMA sweep_copy"))
            for name in self._tables:
                c.execute(sa.text(f'CREATE TABLE sweep_copy."{name}" AS TABLE public."{name}"'))
            for name, body in c.execute(sa.text(
                "SELECT t.tgrelid::regclass::text, p.prosrc FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid "
                "WHERE NOT t.tgisinternal"
            )):
                of = {t for t in _WRITE.findall(body) if t in self._tables}
                self._triggered.setdefault(name.strip('"'), set()).update(of)
            counters = c.execute(sa.text(
                "SELECT sequencename, start_value, last_value FROM pg_sequences WHERE schemaname = 'public'"
            )).all()
            # A number given to a new row is the same after every request.
            self._counters = "SELECT " + ", ".join(
                f"setval('public.\"{name}\"', {last or start}, {str(last is not None).lower()})"
                for name, start, last in counters
            )

    def _thaw(self) -> None:
        if self.engine.dialect.name == "sqlite":
            self._copy.close()

    def _restore(self, written: Set[str]) -> None:
        if self.engine.dialect.name == "sqlite":
            raw = self.engine.raw_connection()
            raw.driver_connection.rollback()
            self._copy.backup(raw.driver_connection)
            raw.close()
            return
        with self.engine.begin() as c:
            c.execute(sa.text("SET LOCAL session_replication_role = replica"))
            c.execute(sa.text(self._counters))
            for name in written:
                c.execute(sa.text(f'DELETE FROM public."{name}"'))
                c.execute(sa.text(f'INSERT INTO public."{name}" SELECT * FROM sweep_copy."{name}"'))

    def _rows(self, name: str) -> Set[str]:
        with self.engine.connect() as c:
            return {
                repr(sorted((k, bytes(v) if isinstance(v, memoryview) else v) for k, v in row.items() if v is not None))
                for row in c.execute(sa.text(f'SELECT * FROM "{name}"')).mappings()
            }

    # -- one request ---------------------------------------------------------
    def ask(self, request: Request, credential: str, person: Optional[Person] = None,
            headers: Optional[Dict[str, str]] = None) -> Answer:
        """Ask, look at what came back and at what changed, and put the
        database back as it was. `person`: whose identifier is under test."""
        from app.core.admin_user.lockout import guard_of
        from tests.principal_matrix import no_leftovers, no_network

        route = request.route
        asked = (route, repr((request.path, request.query, request.body)), credential, person, repr(headers))
        if self._route is not route:
            self._route, self._answers = route, {}
        if asked in self._answers:
            return self._answers[asked]
        url = re.sub(r"\{(\w+)(:\w+)?\}", lambda m: str(request.path.get(m.group(1), A.key)), route.path)
        arguments: Dict[str, Any] = {"params": request.query}
        if route.media == "multipart/form-data":
            body = dict(request.body or {})
            files = {k: v for k, v in body.items() if isinstance(v, tuple)}
            arguments.update(data={k: v for k, v in body.items() if k not in files}, files=files or {"x": ("x", b"x")})
        elif route.media is not None:
            arguments["json"] = request.body
        prepared = self._prepare(route)
        self._daemon()
        self.log.clear()
        self.client.cookies.clear()
        with no_network(), no_processes(), no_leftovers():
            response = self.client.request(
                route.method, url, headers=self._headers(route, credential, headers), follow_redirects=False, **arguments
            )
        log, self.log = self.log, []
        values = [person.key, f"{person.number}", *(f"'{w[person.letter]}'" for w in WRITTEN_AS.values())] if person else []
        if person and person.tenant:
            values.append(f"'{person.tenant}'")
        looked_up = {
            table
            for statement, parameters in log
            if not statement.lstrip()[:6].upper() == "INSERT" and any(v in parameters for v in values)
            for table in _READ.findall(statement)
        }
        written = {t for statement, _ in log for t in _WRITE.findall(statement) if t in self._tables}
        deleted = {t for statement, _ in log for t in _DELETE.findall(statement) if t in self._tables}
        written |= {t for d in deleted for t in self._cascades.get(d, ())}
        written |= {t for w in list(written) for t in self._triggered.get(w, ())}
        touched, mentions = self._changes(written, person, prepared)
        if written or prepared:
            self._restore(written | set(prepared))
        self.log.clear()
        # The count of wrong passwords is kept in the process.
        guard_of(self.app).local.values.clear()
        answer = Answer(response.status_code, response.text, dict(response.headers), looked_up, touched, mentions)
        self._answers[asked] = answer
        return answer

    def _prepare(self, route: Route) -> Dict[str, Set[str]]:
        """Bring the objects of both tenants into the state the route needs;
        the rows of the tables that changed, as they are now."""
        wanted = STATES.get(route.key, [])
        if not wanted:
            return {}
        with self.engine.begin() as c:
            if self.engine.dialect.name == "postgresql":
                c.execute(sa.text("SET LOCAL session_replication_role = replica"))
            for name, values in wanted:
                table = self._tables[name]
                if values is None:
                    c.execute(table.delete())
                    continue
                for person in (A, B):
                    whose = table.c.tenant_id if "tenant_id" in table.c else table.c.id
                    c.execute(table.update().where(whose == person.tenant).values(
                        **{k: v(person) if callable(v) else v for k, v in values.items()}
                    ))
        changed = {name for name, _ in wanted}
        changed |= {child for name in changed for child in self._cascades.get(name, ())}
        return {name: self._rows(name) for name in changed}

    def _changes(self, written: Set[str], person: Optional[Person],
                 prepared: Dict[str, Set[str]]) -> Tuple[List[str], Set[str]]:
        touched, mentions = [], set()
        for name in sorted(written):
            now, before = self._rows(name), prepared.get(name, self.rows[name])
            for row in before - now:
                if _is_of(row, B):
                    touched.append(f"{name}: changed or removed {row[:160]}")
            for row in now - before:
                if f"('tenant_id', '{B.tenant}')" in row:
                    touched.append(f"{name}: written {row[:160]}")
                elif person and person.key in row and name not in _TRAILS:
                    mentions.add(name)
        return touched, mentions


def _is_of(row: str, person: Person) -> bool:
    if "('tenant_id', " in row:
        return f"('tenant_id', '{person.tenant}')" in row
    return person.key in row or f"', {person.number})" in row or f"'{person.tenant}'" in row


def _cascades() -> Dict[str, Set[str]]:
    """Which tables a delete in a table can change besides it."""
    children = defaultdict(set)
    for table in Base.metadata.sorted_tables:
        for fk in table.foreign_keys:
            if fk.ondelete:
                children[fk.column.table.name].add(table.name)
    out = {}
    for name in children:
        found, todo = set(), [name]
        while todo:
            for child in children.get(todo.pop(), ()):
                if child not in found:
                    found.add(child)
                    todo.append(child)
        out[name] = found
    return out


def _every_feature(session) -> None:
    from app.constants.tenant import TENANT_FEATURE_KEYS
    from app.database.models.tenant import Tenant

    for tenant in session.query(Tenant).filter(Tenant.id.in_((A.tenant, B.tenant))):
        tenant.features = {key: True for key in TENANT_FEATURE_KEYS}


def _service_account(h) -> str:
    """The token of a service account of A that holds every permission one can hold."""
    from app.core.admin_user.service_account_principal import NOT_GRANTABLE
    from tests.app_factory import every_permission

    granted = [p.value for p in every_permission() if p.value not in NOT_GRANTABLE]
    r = h.client.post("/v1/admin/service-accounts", headers=h.headers(A.tenant),
                      json={"name": "sweep", "permissions": granted})
    assert r.status_code in (200, 201), r.text
    token = h.client.post(f"/v1/admin/service-accounts/{r.json()['id']}/tokens", headers=h.headers(A.tenant),
                          json={"name": "sweep", "expires_in_days": 1})
    assert token.status_code in (200, 201), token.text
    return token.json()["token"]


# ---------------------------------------------------------------------------
# Judging
# ---------------------------------------------------------------------------


def reason_for(slot: Slot, route: Route) -> Optional[str]:
    """Why a slot with the name of an id names no object of a tenant."""
    return NAMES_NO_OBJECT.get((route.path, str(slot))) or NAMES_NO_OBJECT.get(slot.name)


def is_live(route: Route, slot: Slot, own: Answer, nobody: Answer) -> bool:
    """Whether a case tells anything: A's own object is answered in another
    way than none, or the identifier was looked for in the database. For a
    read by path only the first counts: a list that is empty for A too would
    be as empty for a route without a tenant filter."""
    if own.alike != nobody.alike:
        return True
    return bool(nobody.looked_up) and not (slot.where == "path" and route.method == "GET")


def problems(nobody: Answer, other: Answer) -> List[str]:
    """What is wrong with the answer to A about B's object, given the answer
    about an object that does not exist."""
    out = [f"a value of B in the answer: {column}" for column in leaks(other)]
    out += [f"B's data changed: {change}" for change in other.touched_b]
    if nobody.alike != other.alike:
        out.append(f"not the answer an unknown id gets: {_difference(nobody, other)}")
    more = other.mentions - nobody.mentions
    if more:
        out.append(f"B's identifier was stored where an unknown one was not: {sorted(more)}")
    return out


def _difference(nobody: Answer, other: Answer) -> str:
    (status, text), (status_b, text_b) = nobody.alike, other.alike
    at = next((i for i, (x, y) in enumerate(zip(text, text_b)) if x != y), min(len(text), len(text_b)))
    start = max(0, at - 80)
    return f"{status} ...{text[start:at + 120]!r}, and for B's {status_b} ...{text_b[start:at + 120]!r}"


def leaks(answer: Answer) -> List[str]:
    """What of B is in an answer to A: marked values, by the column they came from."""
    return marks_in(answer.text + repr(answer.headers), B)
