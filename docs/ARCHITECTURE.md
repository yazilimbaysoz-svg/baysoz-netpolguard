# Architecture — baysoz-netpolguard

**Author:** Baysöz Labs <baysozlabs@proton.me>

## Overview

`baysoz-netpolguard` is a deterministic, offline static oracle for Kubernetes NetworkPolicy manifests. It loads YAML, normalizes NetworkPolicy documents into a small internal model, evaluates a fixed rule catalog, and renders results as text, JSON, or SARIF 2.1.0.

```
            +-------------------+
manifest -->| loader.py         |--> PolicyDoc[]
(file/dir)  | - YAML safe_load  |    + parse errors
            | - multi-doc       |
            +---------+---------+
                      |
                      v
            +-------------------+
            | rules.py          |--> Finding[]
            | - RULES catalog   |
            | - evaluate()      |
            +---------+---------+
                      |
                      v
            +-------------------+
            | engine.py         |--> ScanResult
            | - scan_path()     |    (findings + counters)
            +----+----+----+----+
                 |    |    |
         text <--+    |    +--> sarif
       render.py   json    sarif.py
                   render.py
                 |
                 v
              cli.py  (argparse, exit codes)
```

## Modules

| Module | Responsibility |
|---|---|
| `models.py` | Frozen/value data models: `Severity`, `Finding`, `PolicyDoc`, `ScanResult`. |
| `loader.py` | Discovers YAML files, parses multi-doc manifests, filters `kind: NetworkPolicy`, normalizes policyTypes inference, records approximate source line. |
| `rules.py` | The authoritative rule catalog (`RULES`) and `evaluate_policies()` pure function. |
| `engine.py` | Orchestrates load + evaluate, converts parse errors to `NPG000` findings, returns `ScanResult`. |
| `render.py` | Deterministic text and JSON rendering. |
| `sarif.py` | SARIF 2.1.0 emitter (schema, tool driver, rules, results, invocation properties). |
| `cli.py` | `netpolguard` entrypoint: `scan` and `rules` subcommands, `--fail-on`, `--format`, `--output`. |

## Data flow

1. **Discover**: accept a file or directory; collect `*.yaml`/`*.yml` recursively (sorted for determinism).
2. **Parse**: `yaml.safe_load_all`; malformed YAML becomes an `NPG000` error finding (scan continues for other files).
3. **Normalize**: extract `metadata.name/namespace`, `spec.podSelector`, `spec.policyTypes` (or infer), `ingress`/`egress` rule lists. Non-dict/missing shapes are tolerated defensively.
4. **Evaluate**: pure rule checks over `PolicyDoc` list. Cross-document check: duplicate namespace/name (NPG011).
5. **Sort**: findings sorted by `(path, namespace, resource, line, rule_id)` for stable output.
6. **Render/gate**: text/json/sarif; exit code `1` when findings meet `--fail-on` threshold, `0` otherwise, `2` on usage/path errors.

## Rule model

Each rule has a stable ID (`NPGxxx`), title, severity (`error|warning|note`), description, and remediation. The SARIF driver publishes the full catalog so code-scanning UIs show remediation inline.

Severity meaning:
- **error**: likely security exposure or semantic breakage (e.g., allow-all, type/rule mismatch, invalid CIDR math).
- **warning**: risky/default-surprising configuration (world CIDR, empty selectors, missing DNS on restricted egress).
- **note**: clarity/best-practice (explicit protocol, explicit default-deny confirmation).

## Determinism & trust boundary

- No network, no cluster, no external commands, no LLM.
- Same input => same findings and same ordering.
- YAML is parsed with `yaml.safe_load` (no object constructors).
- The tool reads only the paths the user provides.

## Extension points

- Add a rule by declaring it in `RULES` and implementing the check in `evaluate_policies()` / a helper. Tests must cover positive and negative cases.
- New output formats can consume `ScanResult` without touching rules.

## Supply chain

- Runtime dependency: `PyYAML` only.
- Dev dependencies: `pytest`, `ruff`.
- CI runs lint, tests, and self-scan on fixtures.

---
*Baysöz Labs <baysozlabs@proton.me>*
