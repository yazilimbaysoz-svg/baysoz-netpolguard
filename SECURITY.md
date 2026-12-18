# Security Policy — baysoz-netpolguard

**Maintainer:** Baysöz Labs <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
|---|---:|
| 0.1.x | yes |

## Reporting a vulnerability

Please report security issues privately to **Baysöz Labs <baysozlabs@proton.me>**.
Include:
- affected version (`netpolguard --version`)
- reproduction input (minimal YAML manifest) and command
- expected vs actual behavior
- impact assessment (false negative / false positive / crash / code execution)

We aim to acknowledge within 72 hours and provide a fix or mitigation plan as quickly as possible.

## Security model

- **Offline by design:** the tool reads only local files/directories passed on the command line. No network access, no telemetry, no cluster calls.
- **Safe parsing:** YAML is loaded with `yaml.safe_load` / `safe_load_all` (no arbitrary object deserialization).
- **Deterministic:** identical inputs produce identical outputs and exit codes.
- **No mutation:** the tool never modifies input manifests.
- **Least dependencies:** runtime dependency is `PyYAML` only; reduces supply-chain surface.

## Threats / limitations

- **False negatives:** static manifest analysis cannot model runtime CNIs, admission mutations, or workload label drift. A PASS is not proof of runtime isolation.
- **False positives:** some environments intentionally use broad rules (e.g., controlled egress gateway, DNS on non-53). Use `--fail-on` and review findings; rule suppressions are planned.
- **Malformed input:** parse errors are reported as `NPG000` findings; the tool fails closed for the affected file.
- **Not a policy enforcer:** netpolguard is a gate/oracle, not an admission controller.

## Secure development

- CI enforces `pytest`, `ruff` (including Bandit-derived `S` rules), and `semgrep --config p/default --error`.
- No secrets are stored in the repository.
- Releases are tagged from reviewed source.

---
*Baysöz Labs <baysozlabs@proton.me>*
