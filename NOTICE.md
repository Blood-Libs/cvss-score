# NOTICE

`cvss_score` (`Blood-Libs/cvss-score`) is an independent, clean-room pure Blood
implementation of Common Vulnerability Scoring System (CVSS) v2.0, v3.0, v3.1,
and v4.0 vector parsing, validation, canonical serialization, and scoring.

## Upstream Reference Studied

- **Project:** `RustSec/cvss` (crate `cvss` `3.0.0`, 19.1M+ downloads on crates.io)
  - **Repository:** <https://github.com/rustsec/rustsec> (subdirectory `cvss/`)
  - **Crates.io `cvss 3.0.0` VCS SHA (`.cargo_vcs_info.json`):** `4a3aa74ae6c15036d25d26342f8c770a0321edc1`
  - **Original Authors / Copyright:** Tony Arcieri (`tarcieri`) and RustSec contributors
  - **Original License:** Dual-licensed under Apache License, Version 2.0 OR MIT License (`Apache-2.0 OR MIT`)

## Official Specifications Referenced

- **FIRST CVSS v2.0 Complete Guide:** <https://www.first.org/cvss/v2/guide>
- **FIRST CVSS v3.0 Specification:** <https://www.first.org/cvss/v3.0/specification-document>
- **FIRST CVSS v3.1 Specification & Appendix A (Floating Point Rounding):** <https://www.first.org/cvss/v3.1/specification-document>
- **FIRST CVSS v4.0 Specification & MacroVector Lookup Table:** <https://www.first.org/cvss/v4.0/specification-document>
  and <https://github.com/FIRSTdotorg/cvss-v4-calculator>

## Semantics Implemented

- **CVSS v2.0 (`v2.blood`):** all 14 Base, Temporal, and Environmental metrics
  (exact case-sensitive grammar), Base/Temporal/Environmental scoring equations
  with `round_to_1_decimal` half-up rounding (`1e-6` epsilon), unclamped
  intermediate adjusted temporal behavior, and NIST v2 severity mapping.
- **CVSS v3.0 & v3.1 (`v3.blood`):** all 22 Base, Temporal, and Environmental
  metrics plus strict `BaseV3`, `Scope::Unchanged` vs `Scope::Changed`, exact
  v3.0 (`ceil`) vs v3.1 Appendix A (`100_000` integer rule) `roundup`, and
  v3.0 (`^15`) vs v3.1 (`^13`) Modified Impact exponents.
- **CVSS v4.0 (`v4.blood`):** all 32 Base, Threat, Environmental, and
  Supplemental metrics, `V4Nomenclature` (`CVSS-B`, `CVSS-BE`, `CVSS-BT`,
  `CVSS-BTE`), complete 270-entry FIRST MacroVector lookup table, O(1)
  zero-allocation EQ1..EQ6 distance interpolation, and `round_v4`.
- **Unified Dispatch (`cvss.blood`):** `CvssVector` (`V20`, `V30`, `V31`, `V40`)
  with zero-allocation `parse_bytes` / `parse_bytes_range` / `format_into`.

This repository contains no code copied verbatim from any upstream Rust crate;
all Blood source files are original implementations written in Blood `v0.0.26`
and licensed under the Apache License, Version 2.0 (see `LICENSE`).
