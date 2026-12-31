# Changelog

All notable changes to `cvss_score` (`Blood-Libs/cvss-score`) are documented here.

## [0.1.0] - 2026-12-31

### Added
- **Core Types & Rounding (`types.blood`):** `CvssVersion` (`V20`, `V30`, `V31`, `V40`),
  `Severity` (`None`, `Low`, `Medium`, `High`, `Critical` with `Ord`, `as_str`, `code`,
  `parse`, `parse_bytes`), `Score` (`new`, `from_tenths`, `value`, `as_f64`, `tenths`,
  `eq`, `cmp`, `roundup`, `roundup_for_version`, `roundup_v2`, `roundup_v4`, `severity`,
  `severity_v2`, `format_into`, `to_string`), and zero-allocation `CvssError` /
  `CvssErrorKind`.
- **CVSS v2.0 (`v2.blood`):** all 14 Base, Temporal, and Environmental metric enums,
  `VectorV2`, zero-allocation case-sensitive `parse_v2_bytes` / `parse_v2_bytes_range`,
  exact Base / Temporal / Environmental / Exploitability / Impact / Adjusted Impact
  equations, NIST v2 severity mapping, and zero-allocation `format_v2_into`.
- **CVSS v3.0 & v3.1 (`v3.blood`):** all 22 Base, Temporal, and Environmental metric enums,
  strict `BaseV3` (`parse_v3_base_bytes`, `format_v3_base_into`) and full `VectorV3`
  (`parse_v3_bytes`, `parse_v3_bytes_range`, `format_v3_into`), exact v3.0 vs v3.1
  `roundup` and Modified Impact exponents (`^15` vs `^13`), `base_score`, `temporal_score`,
  `environmental_score`, `exploitability`, `impact`, and `severity`.
- **CVSS v4.0 (`v4.blood`):** all 32 Base, Threat, Environmental, and Supplemental metric
  enums, `VectorV4`, `V4Nomenclature`, `MacroVectorV4`, `V4Score`, zero-allocation
  `parse_v4_bytes` / `parse_v4_bytes_range` / `format_v4_into`, complete 270-entry FIRST
  MacroVector lookup table (`V4_LOOKUP`), and O(1) zero-allocation EQ1..EQ6 severity
  distance interpolation.
- **Unified Vector Dispatch (`cvss.blood`):** `CvssVector` (`V20`, `V30`, `V31`, `V40`)
  with zero-allocation `parse_bytes`, `parse_bytes_range`, `format_into`, `score`,
  `score_f64`, `score_tenths`, `severity`, `severity_str`, `parse`, and `to_string`.
- **Verification Suite:** 64 VM BIR tests across `cvss_tests.blood` and
  `budget_property_tests.blood` porting every unit, CVE, and regression test from
  `RustSec/cvss` `3.0.0`, 5 `@budget(max_heap_allocs: 0)` proofs, 5 `std.Tape` property
  tests, and 2 zero-trap fuzz suites.
