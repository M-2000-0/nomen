# nomen

[![CI](https://github.com/M-2000-0/nomen/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/M-2000-0/nomen/actions/workflows/ci.yml)

Rust · ~800 lines of source · no dependencies, no `unsafe`

A DNS stub resolver written against the wire format: query construction, name decompression, TTL cache, `dig`-style CLI.

**The failure it prevents:** treating DNS as a magical API. This repo demonstrates parsing hostile binary input safely — compression pointers that loop, truncated packets, and label lengths that overflow.

## Scope

- UDP query encoder plus response decoder for A, AAAA, CNAME, NS, and TXT records; OPT (41) is skipped leniently.
- Name compression pointers: backwards-only targets, a 128-jump cap, and bounds checks on every read.
- TTL-aware cache keyed by (name, qtype), with negative caching for NXDOMAIN; time is injected, so tests never sleep.
- CLI that prints a zone-file-style answer; no dependencies, one binary.

## Design notes

- **Compression pointers only ever point backwards.** A pointer whose target is not strictly earlier in the packet is rejected, which makes loops impossible by construction; the 128-jump cap bounds the work even for a legal but pathological chain of pointers. Names are built by walking the links until a zero label, with a length check after every append.
- **Every read is bounds-checked before it is used.** The parser never indexes a slice it has not proven long enough, so a truncated packet is an error value rather than a panic — the failure mode is "this response is malformed", not "this process died".
- **Negative caching uses the SOA TTL.** NXDOMAIN is a real answer that deserves a lifetime; it is stored as a distinct `Cached::Negative` so "does not exist" is never confused with "exists, no records of this type".
- **Time is injected as seconds.** The cache never reads the clock, so tests advance a number instead of sleeping and expiry boundaries are checked exactly.

## Usage

```
cargo run -- example.com --type A --server 8.8.8.8:53
cargo run -- example.com --type AAAA --server 1.1.1.1 --timeout 2
```

`--type` accepts A, AAAA, CNAME, NS, TXT. `--server` defaults to `8.8.8.8:53`; a bare IP gets port 53.

## Tests

- Handcrafted packet corpus: valid compressed responses, pointer loops, out-of-bounds and truncated packets, oversized labels, OPT skipping.
- Round-trip: encode a query, decode it, re-encode byte-identically.
- Cache expiry at TTL boundaries and NXDOMAIN kept distinct from an empty answer.
- Entirely offline: the test suite never opens a socket.

Status: passing — 8 tests on CI ([run history](https://github.com/M-2000-0/nomen/actions)).

---

Part of a ten-repo systems portfolio — [M-2000-0](https://github.com/M-2000-0). MIT licensed.
