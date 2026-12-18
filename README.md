# baysoz-netpolguard

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-netpolguard/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-netpolguard/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0-blue)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

**baysoz-netpolguard** is an offline Kubernetes NetworkPolicy conformance and security oracle with deterministic SARIF CI gates.

It statically analyzes NetworkPolicy YAML manifests (no cluster, no network) and catches high-impact footguns: allow-all rules, world-open CIDRs, missing `policyTypes`, egress rules that silently ignore DNS, duplicate policy names, invalid `ipBlock` math, and over-broad selectors.

Built by **Baysöz Labs** (<baysozlabs@proton.me>) — https://github.com/yazilimbaysoz-svg

## Why

Kubernetes NetworkPolicy semantics are easy to get subtly wrong: a missing `policyTypes`, an empty selector, or an egress list without DNS can become a production outage or a segmentation bypass. Existing tools focus on reachability graphs or generic linting; `netpolguard` focuses on deterministic, explainable, CI-native conformance checks with SARIF output. See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md).

## Features

- 17 deterministic rules (NPG000–NPG016) for NetworkPolicy semantic & security footguns
- Offline: reads YAML files/directories only (no cluster, no network calls)
- Outputs: human text, JSON, SARIF 2.1.0
- CI gate: `--fail-on error|warning|never` with stable exit codes
- Safe parsing (`yaml.safe_load`) and deterministic ordering
- Python 3.13+, minimal dependency (`PyYAML`)

## Install

```bash
# with uv (recommended)
uv venv
uv pip install -e .

# or run directly from source
uv run netpolguard --help
```

## Usage

```bash
# Scan a manifest or directory
netpolguard scan ./manifests/

# JSON output
netpolguard scan ./manifests/ --format json

# SARIF 2.1.0 for code scanning
netpolguard scan ./manifests/ --format sarif -o netpolguard.sarif

# CI gate (fail on warnings too)
netpolguard scan ./manifests/ --fail-on warning

# List rules
netpolguard rules
```

## Real CLI output

```text
$ netpolguard --version
baysoz-netpolguard 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

$ netpolguard rules --format text | head -12
baysoz-netpolguard 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

NPG000 [error] YAML parse error
  The manifest could not be parsed as YAML.
  remediation: Fix YAML syntax so the policy can be analyzed.
NPG001 [error] Missing metadata.name
  NetworkPolicy must have a non-empty metadata.name.
  remediation: Set metadata.name to a stable, unique policy name.
NPG002 [warning] Empty podSelector selects all pods
  An empty podSelector ({}) applies the policy to every pod in the namespace.
  remediation: Specify matchLabels/matchExpressions unless a namespace-wide default policy is intended.
NPG003 [warning] policyTypes missing while ingress/egress sections present

$ netpolguard scan examples/bad.yaml --format text
baysoz-netpolguard 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
Scanned 1 NetworkPolicy object(s) across 1 file(s) with 17 rule(s).

[WARNING] NPG002 default/allow-all examples/bad.yaml:1 - Policy 'default/allow-all' uses an empty podSelector and applies to all pods in namespace.
  remediation: Specify matchLabels/matchExpressions unless a namespace-wide default policy is intended.
[WARNING] NPG003 default/allow-all examples/bad.yaml:1 - Policy 'default/allow-all' omits policyTypes; Kubernetes inference may be surprising.
  remediation: Declare policyTypes explicitly as [Ingress], [Egress], or both.
[ERROR] NPG006 default/allow-all examples/bad.yaml:1 - Ingress rule #0 in 'default/allow-all' allows all sources and all ports.
  remediation: Restrict ingress by source peers and/or ports.

Summary: 1 error(s), 2 warning(s), 0 note(s). Status: FAIL
```

## Architecture

```
YAML file/dir
   -> loader.py      (safe_load_all, normalize NetworkPolicy docs)
   -> rules.py       (NPG000-NPG016 deterministic checks)
   -> engine.py      (ScanResult)
   -> render/sarif   (text | json | SARIF 2.1.0)
   -> cli.py         (exit code gate)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for details.

## Rule catalog (highlights)

| ID | Sev | What it catches |
|---|---|---|
| NPG002 | warning | Empty `podSelector` selects all pods in namespace |
| NPG003 | warning | Missing `policyTypes` (ambiguous inference) |
| NPG005 | warning | Egress type declared but no rules (default-deny incl. DNS) |
| NPG006 | error | Allow-all ingress rule (`{}`) |
| NPG007 | error | Allow-all egress rule (`{}`) |
| NPG008 | warning | CIDR `0.0.0.0/0` or `::/0` |
| NPG009 | warning | Restricted egress but no DNS (port 53) allowance |
| NPG011 | error | Duplicate policy name within namespace |
| NPG013 | warning | Invalid/redundant `ipBlock.except` CIDR math |
| NPG016 | error | Rules present but matching `policyTypes` missing (rules ignored) |

Run `netpolguard rules` for the full catalog.

## Development

```bash
uv venv && uv pip install -e . && uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run netpolguard scan tests/ --fail-on never
```

## Security

See [`SECURITY.md`](SECURITY.md). Report issues to **Baysöz Labs <baysozlabs@proton.me>**.

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See [`LICENSE`](LICENSE).

## Attribution

**Baysöz Labs**  
Email: <baysozlabs@proton.me>  
GitHub: https://github.com/yazilimbaysoz-svg
