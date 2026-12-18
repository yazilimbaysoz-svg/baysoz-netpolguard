# Market Research — baysoz-netpolguard

**Author:** Baysöz Labs <baysozlabs@proton.me>  
**Date:** 2026-12-18  
**Status:** Internal product justification (public)

## Problem

Kubernetes NetworkPolicy is the native control plane for pod-level east/west and egress segmentation, but its semantics are notoriously easy to misconfigure:

- **Implicit defaults**: omitting `policyTypes` changes meaning depending on whether `ingress`/`egress` sections exist; reviewers routinely misread intent.
- **Silent default-deny footguns**: declaring `Egress` with no rules blocks DNS (UDP/TCP 53) and breaks workloads in ways that only surface at runtime.
- **Overly-broad selectors**: empty `podSelector` / empty `namespaceSelector` / `0.0.0.0/0` quietly widen trust boundaries.
- **Rule/type drift**: adding egress rules while leaving `policyTypes: [Ingress]` causes Kubernetes to ignore the egress rules entirely — a real policy bypass by configuration error.
- **Duplicate names & invalid CIDR math**: manifest merges and copy/paste produce duplicate policy names or `ipBlock.except` entries outside the parent CIDR.

These failures are high-impact (outage or segmentation bypass) and cheap to prevent statically before apply.

## Ecosystem scan (live)

We surveyed the 2026 landscape for offline NetworkPolicy lint/gate tooling:

- **np-guard/netpol-analyzer** (Go, ~20★, last meaningful update months ago; repo now marked "no longer being maintained") focuses on connectivity *reachability evaluation* (which pod can talk to which) given a workload set. It does not act as a conformance/security lint oracle with SARIF CI gates, and it requires richer workload context.
- **k8s-netpol-analyzer forks** (0★) — small ad-hoc scripts, no rule model, no SARIF, no CI contract.
- **Datree / Polaris / Kubesec / kube-linter** provide generic Kubernetes checks; NetworkPolicy-specific semantic checks (DNS-egress footgun, policyTypes/rule mismatch, ipBlock except validation, allow-all rule detection) are either absent or shallow.
- **Tetragon/Cilium** provide runtime enforcement/observability, not offline manifest conformance gates.
- GitHub search for "networkpolicy reachability static analysis", "kubernetes network policy lint" (2026) shows **no maintained, focused, SARIF-native offline NetworkPolicy conformance oracle**.

**Gap:** a small, deterministic, offline, CI-native NetworkPolicy oracle that encodes the sharp semantic footguns as explicit rules with SARIF 2.1.0 output — usable in pre-merge gates without a cluster.

## Why this is needed now (2026-2027)

- Platform teams are standardizing "default-deny + explicit allow" NetworkPolicy baselines (multi-tenant, PCI, SOC2). Misconfigurations are common during migration.
- GitOps (Argo/Flux) means a bad manifest is a bad production state within minutes; policy-as-code gates must catch semantic errors pre-merge.
- SARIF 2.1.0 is the lingua franca for code scanning (GitHub Code Scanning, GitLab SAST, Azure DevOps). A SARIF-native policy oracle plugs into existing pipelines with zero bespoke glue.
- Regulated environments need offline, deterministic, auditable decisions (no cluster, no network, no LLM).

## Product

`baysoz-netpolguard` is an offline Kubernetes NetworkPolicy conformance and security oracle:

- 16 deterministic rules (NPG001-NPG016) covering identity, selector scope, policyTypes semantics, allow-all exposure, world-CIDR, DNS-egress footgun, duplicate names, namespaceSelector widening, ipBlock validation, and port/protocol clarity.
- Inputs: a YAML file or directory of manifests (multi-doc supported). No cluster. No network.
- Outputs: human text, JSON, SARIF 2.1.0 (with rule catalog + remediations).
- CI gate: `--fail-on error|warning|never` for deterministic exit codes.
- Python 3.13+, `PyYAML` only runtime dep, runs via `uv`.

## Differentiation

| Capability | netpolguard | netpol-analyzer (np-guard) | Generic k8s linters |
|---|---:|---:|---:|
| Offline, no cluster | yes | yes | yes |
| NetworkPolicy semantic footguns (DNS, type drift) | yes | no | partial/no |
| SARIF 2.1.0 native | yes | no | rare |
| Deterministic CI exit gating | yes | n/a | varies |
| Reachability graph simulation | no (by design) | yes | no |
| Zero heavy deps / no Go toolchain needed | yes (Python/uv) | Go binary | varies |

`netpolguard` is deliberately complementary to reachability analyzers: it answers "is this policy safe and well-formed?" before you ask "who can reach whom?".

## Risk / ethics

- Static heuristics can produce false positives (e.g., DNS provided via sidecar/host resolver on non-53 path). Findings are explainable, severity-tiered, and `--fail-on` is configurable.
- No network access, no telemetry, no LLM. Deterministic output for the same input.

## Conclusion

There is a clear, unserved niche for a focused, SARIF-native, offline NetworkPolicy conformance oracle. `baysoz-netpolguard` fills it with a small, auditable rule engine suitable for platform CI gates in 2026-2027.

---
*Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg*
