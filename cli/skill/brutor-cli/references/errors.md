# Error codes

Generated from `brutor commands --json` (`error_codes`). A failed command writes one `Error` document on standard error; branch on its `error.code` and the exit code. A server's own refusal code, when it sent one, is passed through as `error.code` and maps to the exit code of its HTTP status.

| Code | Exit | Meaning |
|---|---|---|
| `unexpected` | 1 | A failure the CLI did not expect (a bug: please report it) |
| `invalid_response` | 1 | The server's answer is not what the operation documents |
| `output_failed` | 1 | The output could not be written (a closed pipe, a full disk) |
| `usage` | 2 | Bad flags or arguments |
| `input_required` | 2 | Input is needed and the CLI may not prompt: pass the flag or variable the message names |
| `invalid_file` | 2 | A file cannot be read, or is not a valid document |
| `not_authenticated` | 3 | The server refused the credential, or the session ended |
| `no_credential` | 3 | The profile has no credential: sign in |
| `keychain_unavailable` | 2 | No OS keychain is reachable to keep the credential: use BRUTOR_TOKEN, or --insecure-file-storage |
| `permission_denied` | 4 | The server refused the action for this principal (no refusal code given) |
| `not_found` | 5 | The server has no such resource, or it expired |
| `conflict` | 6 | The resource's state does not allow it (no refusal code given) |
| `invalid` | 7 | The server refused the request's content |
| `changes_present` | 8 | `diff --exit-code` found changes |
| `gate_failed` | 9 | A gate failed |
| `pending` | 10 | Accepted, not complete yet |
| `incomplete` | 13 | A check could not look at everything |
| `timeout` | 11 | The request's time budget (`--timeout`) ran out before an answer |
| `wait_timeout` | 10 | `--wait` ran out before the server completed |
| `network` | 11 | The server could not be reached |
| `tls` | 11 | The TLS handshake or the server's certificate failed |
| `server_error` | 11 | The server failed (5xx but 501) |
| `rate_limited` | 11 | Rate-limited (429) after the retry budget |
| `not_available` | 12 | The feature or operation is not available on this server or not licensed |
| `interrupted` | 130 | Interrupted (Ctrl-C) |
| `secret_literal` | 2 | A secret is written as a value where only a `secretRef` (env or file) is allowed |
| `kind_not_available` | 12 | A document's kind is neither this server's nor an installed configuration provider's |
| `schema_unavailable` | 12 | No JSON Schema of a kind is available offline |
| `provider_not_installed` | 12 | A registered configuration provider has no executable brutor-<name> on PATH |
| `provider_unavailable` | 11 | A configuration provider cannot be reached |
| `provider_contract` | 12 | A configuration provider does not keep the provider contract (its description or an answer) |
| `expand_kind_not_allowed` | 7 | A provider's expansion generated a document of a provider kind or an unknown kind |
| `expand_label_missing` | 7 | A generated document lacks its `ai.brutor/generated-by` label, names a stack the expansion did not declare, or sets another reserved label |
| `expand_digest_mismatch` | 1 | A provider's expansion answered for other documents than sent, or an `outputDigest` that is not its documents' |
| `generated_conflict` | 6 | A generated document is the same resource (kind, scope and name) as a hand-written one or another provider's |
| `stale_plan` | 6 | What a saved plan was made against has changed (a provider's expansion): plan again |
| `plan_expired` | 6 | A saved plan is past its `expires_at`: plan again |
| `plan_invalid` | 7 | A saved plan file was changed, or is not a saved plan |
| `not_owned` | 6 | No stack owns the resource: `brutor delete` deletes only what a stack owns |
