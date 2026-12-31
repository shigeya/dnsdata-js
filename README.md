# dnsdata-js

A low-level DNS and DNSSEC protocol library for TypeScript.

`dnsdata-js` handles wire format encoding/decoding, zone file parsing,
DNSSEC signature verification and chain validation, and a wide range of
resource record types. Intended for building DNS tools, validators, custom
resolvers, and protocol experiments where direct control over wire-level
details matters more than a turnkey resolver API.

Sibling implementations in Go,
[`dnsdata-go`](https://github.com/shigeya/dnsdata-go), and in Rust,
[`dnsdata-rs`](https://github.com/shigeya/dnsdata-rs), are developed in
parallel with the same version numbers. This one and the Go one share the
`~/.dnsdata/` on-disk location so root trust anchors and similar artifacts
are interoperable.

> **Status: 0.25.0.** The API is still evolving — expect breaking
> changes before `1.0`. Not yet published to npm; install from source.

## Highlights

- **No external crypto.** All DNSSEC signing and verification goes through
  Node's built-in `crypto` module.
- **Wide algorithm coverage.** RSA/SHA-1, RSA/SHA-256, RSA/SHA-512,
  ECDSA P-256, ECDSA P-384, Ed25519, Ed448.
- **Full DNSSEC chain verification.** Validate from the IANA root trust
  anchor down to any zone, with KSK/ZSK separation, DS digest checks
  (SHA-1/256/384), and any-valid RRSIG semantics per RFC 4035 §5.3.3.
- **Binary correctness.** All wire format uses `Uint8Array`; `Buffer` only
  appears at Node crypto boundaries.

For the full list of supported RR types, library API examples, and CLI
usage, see [`docs/USAGE.md`](docs/USAGE.md).

## Heritage

Ported from `wide-cpp-lib`, a C++ DNS library by Shigeya Suzuki used in
research and operational contexts. This TypeScript implementation
preserves the layered design and naming (e.g. `ns_type`, `ns_class`, the
handler registry pattern) so cross-referencing the two codebases is
straightforward.

## Installation

The package is not yet published to npm. To use from source:

```bash
git clone https://github.com/shigeya/dnsdata-js.git
cd dnsdata-js
npm install
cd packages/core
npm install
```

Requirements: Node.js 14 or newer. The library uses Node's `crypto`, `net`,
`tls` and `dgram`, so it does not run in a browser. There, use the WebAssembly
module of [dnsdata-rs](https://github.com/shigeya/dnsdata-rs#browser),
`crates/dnsdata-wasm`: it has its own cryptography, takes the option names of
this library's `VerifierOptions`, and gives the same verdicts and result JSON.

## Quick start

```typescript
import { DNSSecZone } from './packages/core/src/lib/dnssec_zone';
import './packages/core/src/lib/dnssec_rr';

const zone = new DNSSecZone();
zone.read_string(`
$ORIGIN example.com.
$TTL 3600
@   IN  SOA   ns1.example.com. admin.example.com. (
              2024010101 7200 3600 1209600 3600 )
    IN  NS    ns1.example.com.
ns1 IN  A     192.0.2.1
`);
console.log(zone.find_rrset('ns1.example.com.', 1).map((rr) => rr.value));
```

See [`docs/USAGE.md`](docs/USAGE.md) for DNSSEC validation, CLI usage,
and full examples.

## Test

```bash
cd packages/core && npx jest
```

269 tests across 22 suites covering wire format, zone parsing, DNSSEC
verification (all supported algorithms), and every supported RR type.

## Documentation

- [`DESIGN.md`](DESIGN.md) — API contract (mirrors mailsec-probe
  `DESIGN.md §16` and the Go sibling's `DESIGN.md §4`), package
  responsibilities, roadmap.
- [`docs/USAGE.md`](docs/USAGE.md) — library API, CLI, supported RR
  types, development commands.
- [`docs/SIBLING.md`](docs/SIBLING.md) — sibling-implementation model,
  cross-repo module mapping, drift policy, TS-specific surface.
- [`CHANGELOG.md`](CHANGELOG.md) — versioned change history (aligned
  with the Go sibling's version numbers).
- [`CLAUDE.md`](CLAUDE.md) — module-by-module internals and design
  patterns.

## Related

- **[dnsdata-go](https://github.com/shigeya/dnsdata-go)** — Go sibling
  implementation. Shares the `~/.dnsdata/` user-data location with this
  project.
- **[dnsdata-rs](https://github.com/shigeya/dnsdata-rs)** — Rust sibling
  implementation, for native programs and for the browser
  (`wasm32-unknown-unknown`).

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

The design, implementation, and documentation in this repository were
produced in collaboration with [Claude](https://www.anthropic.com/claude)
models (Claude Opus 4.6, 4.7, 4.8, 5 and 5.5, and Claude Fable 5) running
inside [Claude Code](https://www.anthropic.com/claude-code).
