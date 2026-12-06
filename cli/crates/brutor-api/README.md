# brutor-api: the CLI's generated API client

The typed client the `brutor` CLI calls the Brutor APIs through. Two modules,
each generated from a recorded OpenAPI document and committed:

| Module | Document | Surface |
|---|---|---|
| `control_plane` | `control-plane/tests/fixtures/openapi_snapshot_community.json` | the Community control plane's Admin API |
| `runtime` | `core-gateway/tests/fixtures/openapi_snapshot.json` | the core gateway's Runtime API |

`src/generated/` is written by `cargo xtask codegen` (in `cli/`) and never
edited by hand. The rest of `src/` is hand-written: the operation descriptors,
request encoding, answer decoding, the error, and the `Transport` trait. The
crate does no I/O: the CLI's HTTP transport implements `Transport`.

## The coverage ledger

`cli/api-coverage.yaml` classifies every operation of both documents: bound
(`command:`, the `brutor` command that calls it) or excluded (`excluded:`, the
reason), by exact operation (`op: "METHOD /path"`) or by path pattern
(`prefix:`). Operations are bound by method and path, never by the server's
operation ids. The header of the ledger documents the format.

`cargo xtask codegen --check` (CI: `cli.yml`, job "Generated client and
coverage ledger") fails when:

- an operation of a document is not classified (a new server operation is a
  decision, not drift), or an entry classifies nothing;
- a bound operation answers untyped JSON (`untyped-answer`) or is a list
  without `x-brutor-pagination` (`unpaginated-list`) and the ledger does not
  record that refusal, or records one that no longer holds. Refused
  operations are not generated: the API is fixed, not papered over;
- a declared pagination breaks its style (below).
- a bound operation is under an `enterprise_route_prefixes` entry of
  `editions.yaml` (a Community build never binds an Enterprise operation;
  `check_editions.py` checks the committed files too);
- the committed `src/generated/` differs by one byte from what the documents
  and the ledger produce.

## Binding an operation

1. Change its ledger entry to `{op: "METHOD /path", command: <command>}`.
2. `cargo xtask codegen`. If it is refused, type the server's answer (or
   declare its pagination) and re-record the document, or record the
   refusal for now (`refused: untyped-answer`).
3. Commit the ledger and `src/generated/` together.

The schemas are generated as shapes, not constraints (no patterns, bounds,
formats or defaults: the server is the one validator), so an answer that
gains a member, or a constraint the server relaxes, never breaks the CLI.

## Pagination

A list declares how it pages with the operation extension
`x-brutor-pagination`, in one of two styles; the generator checks the
declaration against the operation and copies it into the operation's
descriptor (`Operation::pagination`, `Pagination::Offset` or
`Pagination::Cursor`):

| Style | Declaration | The operation | The answer |
|---|---|---|---|
| `offset`: a collection with a size | `{style: offset, limit_max: N, items: <member>}` | integer query `limit` (minimum 1, maximum N) and `offset` (minimum 0) | an object with the required integers `total`, `limit`, `offset` and the page under `items` (an array, or a map by id) |
| `cursor`: a stream that grows while read | `{style: cursor, limit_max: N, items: <member>, cursor: <parameter>, next: <member>}` | integer query `limit` (minimum 1, maximum N) and the query parameter `cursor` | an object with the page under `items` and the nullable `next`: the value of `cursor` for the next page, null when the stream holds nothing more for now; no total |

Only a `GET` pages, and a bare JSON array cannot: the answer is an object
that says where the page is. The servers' side of the contract is
`control-plane/app/api/v1/pagination.py` (and its test,
`tests/test_pagination_contract.py`).

## After an API change

`cli/scripts/regen-api.sh` runs the whole order: the control plane's
documents, the core's, then `cargo xtask codegen`. `--codegen-only` runs the
last step alone; `--dry-run` prints the steps. `--scratch DIR` records the
documents into DIR instead (the committed ones untouched) and runs
`cargo xtask codegen --documents DIR --out DIR/generated` against them: what
a server change would bind, before the documents are re-recorded. Commit the documents, the
ledger and the client in the same change, so the reviewer sees the API diff
and the client diff together.

Each module's `DOCUMENT_SHA256` is the digest the servers report on
`/version` (SHA-256 of the canonical JSON text, RFC 8785, without
`info.version`); a server whose digest differs serves another API than the
one the CLI was generated from.
