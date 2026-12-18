# Changelog — baysoz-netpolguard

All notable changes to this project will be documented in this file.

Maintained by **Baysöz Labs <baysozlabs@proton.me>**.

## [0.1.0] - 2026-12-18

### Added
- Initial release of `baysoz-netpolguard`, an offline Kubernetes NetworkPolicy conformance and security oracle.
- Deterministic rule engine (NPG000-NPG016) covering parse errors, selector scope, policyTypes semantics, allow-all/world exposure, DNS-egress footgun, ipBlock validation, and port/protocol clarity.
- CLI (`netpolguard`) with `scan` and `rules` commands.
- Output formats: human text, JSON, and SARIF 2.1.0.
- CI gating via `--fail-on error|warning|never`.
- Test suite, ruff configuration, CI workflow, and project documentation.

---
*Baysöz Labs <baysozlabs@proton.me>*
