# Plan — baysoz-netpolguard

**Author:** Baysöz Labs <baysozlabs@proton.me>

## Objective
Deliver a production-grade, offline Kubernetes NetworkPolicy conformance and security oracle with deterministic SARIF CI gates.

## Delivered (v0.1.0)
- [x] Market research and ecosystem gap analysis (`docs/MARKET_RESEARCH.md`)
- [x] Architecture and rule model (`docs/ARCHITECTURE.md`)
- [x] Rule engine NPG000-NPG016 covering:
  - parse/identity (NPG000, NPG001, NPG011)
  - selector scope (NPG002, NPG012)
  - policyTypes semantics (NPG003, NPG004, NPG005, NPG010, NPG016)
  - exposure (NPG006, NPG007, NPG008, NPG015)
  - egress DNS footgun (NPG009)
  - CIDR validity (NPG013)
  - port/protocol clarity (NPG014)
- [x] CLI: `scan` + `rules`, text/json/sarif, `--fail-on`, `--output`
- [x] Test suite (pytest) covering rules, CLI, SARIF/JSON structure, parse errors
- [x] Quality gates: ruff (E,F,W,S,B), semgrep (p/default), pytest
- [x] CI workflow (GitHub Actions)
- [x] Docs: README, SECURITY, CHANGELOG, LICENSE

## Next (v0.2.x)
- [ ] Namespace-scoped cross-policy aggregation (detect "no default-deny" baseline per namespace)
- [ ] NamedPort resolution hints when a pod inventory is optionally supplied
- [ ] Rule suppression annotations (`netpolguard.baysoz.dev/ignore: NPG002`)
- [ ] JSON schema for machine-readable config
- [ ] Support for `endPort` and `port` range validation

## Non-goals
- No cluster connectivity, no live reachability probing.
- No auto-remediation/mutation of manifests.
- No LLM inference.

---
*Baysöz Labs <baysozlabs@proton.me>*
