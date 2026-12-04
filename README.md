# nomen

A DNS stub resolver written against the wire format: query construction, name decompression, TTL cache, `dig`-style CLI.

**The failure it prevents:** treating DNS as a magical API. This repo demonstrates parsing hostile binary input safely — compression pointers that loop, truncated packets, and label lengths that overflow.

## Scope

- UDP query encoder plus response decoder for A, AAAA, CNAME, NS, and TXT records; OPT (41) is skipped leniently.
- Name compression pointers: backwards-only targets, a 128-jump cap, and bounds checks on every read.
- TTL-aware cache keyed by (name, qtype), with negative caching for NXDOMAIN; time is injected, so tests never sleep.
- CLI that prints a zone-file-style answer; no dependencies, one binary.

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

Status: working, tests passing.
