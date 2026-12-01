# Vendored: the SPIFFE Workload API definition

| File | Source | sha256 |
|---|---|---|
| `workload.proto` | `github.com/spiffe/go-spiffe`, tag `v2.9.0` (commit `77c6d2e0c1203e36804e26a02faa8f893d72e7e5`), path `proto/spiffe/workload/workload.proto` | `d25fb04b13019b27daabc5deaa37f886205289be9df865c4fd6ab4f313ae69df` |
| `LICENSE` | the same tag, `LICENSE` (Apache License 2.0) | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` |

Copied byte for byte, unchanged. The helper does not ship this file: its Workload API client
(`src/spiffe/codec.ts`) encodes and decodes the messages it uses with the field numbers declared
here, and a test holds the two equal. Copyright: the SPIFFE authors, under the Apache License 2.0
(`LICENSE` beside this file).
