# `cvss_score` — Pure Blood Zero-Alloc CVSS v2.0 / v3.0 / v3.1 / v4.0 Library

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/cvss-score/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/cvss-score/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-apache2.svg" alt="Apache-2.0"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/cvss-score@v0.1.0 --name cvss_score`
> **Docs & Benchmarks:** [blood-libs.github.io/cvss-score/](https://blood-libs.github.io/cvss-score/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Security & Crypto

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.700 ms | 7.177 ms | **Blood 10.25× faster** |
| WASM32 `Oz` gz | 13.8 KiB | 31.9 KiB | -57% |
| Native ELF / RSS | 183.4 KiB / 1900 KiB | 389.2 KiB / 2836 KiB | -53% ELF |
| LLVM Tests | 64/64 passed (1.01s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

Clean-room, zero-allocation **Common Vulnerability Scoring System (CVSS)** parser,
validator, canonical serializer, and official FIRST score/severity calculator in pure
**Blood `v0.0.26`** with full semantic parity against [`RustSec/cvss`](https://github.com/rustsec/rustsec)
(`cvss 3.0.0`, 19.1M+ downloads, `Apache-2.0 OR MIT`) across **CVSS v2.0, v3.0, v3.1, and v4.0**.

## Capabilities & Scope

- **Core Types & Rounding (`types.blood`):**
  - `CvssVersion` (`V20`, `V30`, `V31`, `V40`), `Severity` (`None`, `Low`, `Medium`, `High`,
    `Critical` with `Ord`, `as_str`, `code`, and case-insensitive `parse`/`parse_bytes`),
    `Score` (`value`/`as_f64`, `tenths`, `from_tenths`, `cmp`, `roundup`,
    `roundup_for_version`, `roundup_v2`, `roundup_v4`, zero-alloc `format_into`), and
    zero-allocation typed errors (`CvssError`, `CvssErrorKind`).
- **CVSS v2.0 (`v2.blood`):**
  - All 14 Base (`AV`, `AC`, `Au`, `C`, `I`, `A`), Temporal (`E`, `RL`, `RC`), and
    Environmental (`CDP`, `TD`, `CR`, `IR`, `AR`) metrics with exact case-sensitive parsing,
    mandatory base metric validation, and duplicate rejection.
  - Complete Base, Temporal, Environmental, Exploitability, Impact, and Adjusted Impact
    equations (including FIRST unclamped intermediate adjusted temporal semantics and
    NIST v2 severity scale).
- **CVSS v3.0 & v3.1 (`v3.blood`):**
  - Compact strict `BaseV3` (`parse_v3_base_bytes`, `format_v3_base_into`, `score`, `severity`)
    and full `VectorV3` covering all 22 Base, Temporal, and Environmental metrics
    (`parse_v3_bytes`, `format_v3_into`, `base_score`, `temporal_score`,
    `environmental_score`, `exploitability`, `impact`, `severity`).
  - Exact v3.0 vs v3.1 differences: `roundup_for_version` (`ceil` in v3.0 vs Appendix A
    integer truncation in v3.1) and Modified Impact Changed Scope exponents (`^15` in v3.0 vs
    `(miss * 0.9731 - 0.02)^13` in v3.1).
- **CVSS v4.0 (`v4.blood`):**
  - All 32 Base (11 mandatory), Threat (`E`), Environmental (14), and Supplemental (6,
    including mixed-case `U:Clear/Green/Amber/Red`) metrics.
  - `V4Nomenclature` (`CVSS-B`, `CVSS-BE`, `CVSS-BT`, `CVSS-BTE`), `MacroVectorV4`
    (`EQ1..EQ6`), `V4Score`, complete 270-entry FIRST MacroVector lookup table (`V4_LOOKUP`),
    and O(1) zero-allocation decomposed EQ1..EQ6 severity distance interpolation.
- **Unified Dispatch (`cvss.blood`):**
  - `CvssVector` (`V20`, `V30`, `V31`, `V40`) with zero-allocation `parse_bytes`,
    `parse_bytes_range`, `format_into`, `score`, `score_f64`, `score_tenths`, `severity`,
    `severity_str`, plus ergonomic `parse` and `to_string`.

## Design Highlights

- **Pure & freestanding:** `caps: []`, `0 unsafe`, `0 extern service`, **0 external
  dependencies** (`std` only) — compiles identically on native LLVM, BIR VM, and freestanding
  `wasm32-unknown-unknown` (`0` host imports).
- **Proven zero-allocation hot paths (`@budget(max_heap_allocs: 0)`):** `parse_bytes`,
  `parse_bytes_range`, `parse_v2_bytes`, `parse_v3_bytes`, `parse_v3_base_bytes`,
  `parse_v4_bytes`, all v2/v3/v4 scoring equations (including CVSS v4.0 MacroVector
  interpolation with zero temporary strings!), and all `format_*_into` serializers pass
  `@budget(max_heap_allocs: 0)` verification in the Blood BIR VM.
- **Verified & fuzz-hardened:** 64 VM BIR tests across `cvss_tests.blood` and
  `budget_property_tests.blood` porting every unit, CVE, and regression test from
  `cvss 3.0.0`, all 270 CVSS v4.0 MacroVectors, 5 `@budget(max_heap_allocs: 0)` proofs,
  5 `std.Tape` property tests (round-trip, `0.0 <= score <= 10.0`, severity monotonicity,
  `temporal <= base`, permutation invariance), and 2 zero-trap fuzz suites.

## Installation

Add `cvss_score` to your `package.blood`:

```blood
Package {
    name: "my_app"
    src: "."
    deps: [
        Dep { name: "cvss_score", git: "https://github.com/Blood-Libs/cvss-score", tag: "v0.1.0", caps: [] }
    ]
    caps: []
}
```

## Quick Start

### Unified Parsing, Scoring & Severity

```blood
let v3: cvss_score.CvssVector = cvss_score.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")?
assert v3.version() == .V31
assert v3.score_f64() == 9.8
assert v3.severity() == .Critical
assert v3.severity_str() == "critical"

let v4: cvss_score.VectorV4 = cvss_score.parse_v4(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
)?
assert v4.score().value() == 9.3
assert v4.score().to_string() == "9.3 (CVSS-B)"
```

### Zero-Alloc Byte Pipeline (`@budget(max_heap_allocs: 0)`)

```blood
let b: cvss_score.BaseV3 = cvss_score.parse_v3_base_bytes(
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
)?
assert b.score().tenths() == 61u16
assert b.severity() == .Medium

let buf: [u8; 64] = [0u8; 64]
let n: u64 = cvss_score.format_v3_base_into(b, mut buf)?
assert n == 44u64
```

## Parity & Coverage vs Upstream `cvss 3.0.0`

| Capability | Upstream `cvss 3.0.0` | `cvss_score` `v0.1.0` |
|---|---|---|
| Unified `Cvss` dispatch (`v2.0`, `v3.0`, `v3.1`, `v4.0`) | Yes | Yes (`CvssVector`, zero-alloc) |
| CVSS v2.0 Base + Temporal + Environmental parse/score/display | Yes | Yes (`VectorV2`, zero-alloc) |
| CVSS v3.0 & v3.1 Base + Temporal + Environmental parse/score/display | Yes | Yes (`VectorV3` + strict `BaseV3`, zero-alloc) |
| CVSS v3.0 vs v3.1 `roundup` & Modified Impact exponent (`^15` vs `^13`) | Yes | Yes (bit-exact IEEE-754) |
| CVSS v4.0 all 32 metrics + Nomenclature + MacroVector EQ1..EQ6 scoring | Yes (`Vec`/`format!`) | Yes (O(1) flat table, 0 heap allocs) |
| Qualitative `Severity` (`None`..`Critical`, NIST v2 scale, case-insensitive parse) | Yes | Yes |
| Error payload strings (`Error { value: String }`) | Heap `String` | Zero-alloc `CvssError { kind, at, metric_code }` |
| `serde` `Serialize` / `Deserialize` feature | Optional feature | Out of scope (pure core, zero external deps) |

## Known Limitations

- Optional Rust `serde` integration is intentionally omitted to keep `cvss_score`
  dependency-free (`std` only).
- `CvssError` carries `(kind, byte_offset, metric_code)` rather than heap-allocated offending
  substrings so error paths remain 100% `@budget(max_heap_allocs: 0)` zero-allocation.

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `cvss` 3.0.0 using identical fixtures, identical FNV-1a 64-bit output checksums (`3151625121969010223`), ABBA interleaving, and `5×` liveness gates. Full harness and all 280 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 280-cvss-score Benchmark Workload (CVSS v2.0 / v3.0 / v3.1 / v4.0 Parse, Score, Severity & Canonical Formatting)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.700 ms/call | 7.177 ms/call | **Blood 10.25× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1900 KiB | 2836 KiB | -33% |
| **Native ELF binary** (stripped release) | 183.4 KiB | 389.2 KiB | -53% |
| **Release build time** (cold) | 2.8s | 3.7s | 1.3× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 0.825 ms/call | 11.394 ms/call | **Blood 13.81× faster** |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 44.1 KiB / **13.2 KiB** | 117.5 KiB / 33.8 KiB | -61% gzip |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 36.5 KiB / **13.8 KiB** | 89.4 KiB / 31.9 KiB | -57% gzip |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=64 executed=64 passed=64 failed=0 skipped=0 refused=0` (1.01s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 10.25× faster natively** (`0.700 ms` vs `7.177 ms`) and **Blood is 13.81× faster in WASM32** (-57% `Oz` gz), with `0 unsafe`, `caps: []`, -53% native ELF, and -33% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## Credits & License

- Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE)).
- Upstream attribution and FIRST specification references are documented in [`NOTICE.md`](NOTICE.md).
