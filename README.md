# ckb-idl-cli

`ckb-idl-cli` provides the `ckb-idl` command-line tool for packaging an exact
IDL 0.1.0 artifact with a CKB executable. Its job is deliberately narrow:
validate a canonical IDL, bind that exact byte sequence to a clean executable,
and verify the resulting deployment bundle.

It does not generate IDLs, invoke Cargo, or infer witness types. Contract
Makefiles own building and `ckb-idl-export` owns authoritative IDL generation.

## Intended workflow

```text
Rust witness definitions
        │
        ▼
ckb-idl-derive + ckb-idl-export
        │
        ▼
canonical IDL artifact + clean executable
        │
        ▼
ckb-idl bind
        │
        ▼
bound executable + frozen IDL + binding manifest
        │
        ▼
deployer submits bound executable unchanged
```

The IDL is a commitment input, not merely metadata. `ckb-idl` will validate
RFC 8785 canonical bytes and hash those exact bytes; it must never prettify,
minify, normalize, or rewrite the IDL before hashing.

## Status

`validate`, `bind`, `verify`, and `inspect` are implemented. Registry
publication, deployment registration, and public verification-status retrieval
are also available. The CLI never submits a CKB transaction or implicitly binds
an executable during publication.

## Command interface

```text
ckb-idl validate --idl <path>
ckb-idl bind --executable <clean> --idl <canonical-idl> --out-dir <dir>
ckb-idl verify --executable <bound> --idl <frozen-idl> [--manifest <path>]
ckb-idl inspect --executable <bound>
ckb-idl publish --namespace <name> --package <name> --version <version> \
  --executable <path> [--idl <path>] [--manifest <path>]
ckb-idl register-deployment --namespace <name> --package <name> \
  --version <version> --executable-sha256 <digest> --network <network> \
  --transaction-hash <hash> --output-index <index> --hash-type <type> \
  --code-hash <hash>
ckb-idl status --namespace <name> --package <name> --version <version>
ckb-idl ping [--registry-url <url>] [--ready]
```

Use `ckb-idl --help` for the current argument-level help.

Stable non-parser error codes are:

| Exit code | Category |
|---:|---|
| 3 | `invalid_document` |
| 4 | `invalid_trailer` |
| 5 | `commitment_mismatch` |
| 6 | `manifest_mismatch` |
| 7 | `io_error`, `filesystem_safety`, `registry_error`, or `not_implemented` |

## Registry publication

The Registry URL defaults to `http://localhost:3000` and can be overridden with
`--registry-url`. Mutating commands require the Registry's opaque browser
session cookie, supplied with `--session-cookie` or `CKB_REGISTRY_SESSION`.
The cookie is not a GitHub access token; the current Registry does not expose a
separate CLI token exchange.

`publish` requires an executable and accepts an optional exact canonical IDL.
If `--manifest` is supplied, the existing local `verify` logic validates the
complete bundle before any artifact is uploaded. Publication uploads exact
bytes and creates the release; it does not bind, deploy, or register a chain
outpoint. A release's namespace and package must already exist in the Registry.

`register-deployment` records an existing transaction/output declaration only.
It does not submit a transaction or claim that verification has completed.
`status` uses the public release-read endpoint and displays the Registry's
registration, verification, observation, and freshness projection.

`ping` calls public `GET /health`, similar to `redis-cli PING`. Use `--ready`
to call `GET /health/ready` and check database, Redis, and storage dependencies
as well.

## Binding Trailer 1

The `bind` command appends exactly 46 bytes:

```text
payload = version_u8 || flags_u8 || sha256(canonical_idl_bytes)
bound_code_data = clean_executable || payload || payload_length_u32_le || magic_8
```

| Field | Value |
|---|---|
| Version | `1` |
| Flags | `0` |
| Payload length | `34` bytes |
| Magic | `434b4249444c0000` (`CKBIDL` followed by two zero bytes) |
| Total trailer length | `46` bytes |

The IDL digest is raw SHA-256 over exact canonical IDL bytes. Bundle manifests
will additionally record CKB-personalized data hashes for both the clean
executable and complete bound code data.

## Bundle output

For example:

```text
ckb-idl bind \
  --executable build/release/authorization-choice-lock \
  --idl artifacts/authorization-choice-lock.idl.json \
  --out-dir dist/authorization-choice-lock
```

will create:

```text
dist/authorization-choice-lock/
├── authorization-choice-lock
├── authorization-choice-lock.idl.json
└── authorization-choice-lock.binding.json
```

The frozen IDL is byte-for-byte identical to the supplied IDL. Binding refuses
to overwrite destinations, rebind an already-bound executable, or silently
accept malformed trailer-like input.

## Development

The project currently uses a sibling-path `ckb-idl-client` dependency for local
development. Before isolated CI or release packaging, coordinated crates must
use published or commit-pinned Git dependencies instead.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run --bin ckb-idl -- --help
```
