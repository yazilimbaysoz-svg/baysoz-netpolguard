"""Deterministic NetworkPolicy conformance and security rules.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import ipaddress
from typing import Any

from .models import Finding, PolicyDoc, Severity

RULES: dict[str, dict[str, str]] = {
    "NPG000": {
        "title": "YAML parse error",
        "severity": "error",
        "description": "The manifest could not be parsed as YAML.",
        "remediation": "Fix YAML syntax so the policy can be analyzed.",
    },
    "NPG001": {
        "title": "Missing metadata.name",
        "severity": "error",
        "description": "NetworkPolicy must have a non-empty metadata.name.",
        "remediation": "Set metadata.name to a stable, unique policy name.",
    },
    "NPG002": {
        "title": "Empty podSelector selects all pods",
        "severity": "warning",
        "description": (
            "An empty podSelector ({}) applies the policy to every pod in the namespace."
        ),
        "remediation": (
            "Specify matchLabels/matchExpressions unless a namespace-wide default "
            "policy is intended."
        ),
    },
    "NPG003": {
        "title": "policyTypes missing while ingress/egress sections present",
        "severity": "warning",
        "description": (
            "When policyTypes is omitted, Kubernetes infers types in ways that can "
            "surprise reviewers."
        ),
        "remediation": "Declare policyTypes explicitly as [Ingress], [Egress], or both.",
    },
    "NPG004": {
        "title": "Ingress policyType declared but no ingress rules (default deny all ingress)",
        "severity": "note",
        "description": (
            "Declaring Ingress with no rules denies all ingress traffic to selected pods."
        ),
        "remediation": "Add explicit ingress rules or confirm default-deny is intentional.",
    },
    "NPG005": {
        "title": "Egress policyType declared but no egress rules (default deny all egress)",
        "severity": "warning",
        "description": (
            "Declaring Egress with no rules denies all egress, including DNS, which "
            "commonly breaks workloads."
        ),
        "remediation": "Add explicit egress rules including DNS (UDP/TCP 53) when required.",
    },
    "NPG006": {
        "title": "Allow-all ingress rule",
        "severity": "error",
        "description": "An ingress rule with no 'from' and no 'ports' allows all ingress traffic.",
        "remediation": "Restrict ingress by source peers and/or ports.",
    },
    "NPG007": {
        "title": "Allow-all egress rule",
        "severity": "error",
        "description": "An egress rule with no 'to' and no 'ports' allows all egress traffic.",
        "remediation": "Restrict egress by destination peers and/or ports.",
    },
    "NPG008": {
        "title": "CIDR allows entire internet",
        "severity": "warning",
        "description": (
            "A rule permits 0.0.0.0/0 or ::/0 which exposes the selector to the "
            "whole internet range."
        ),
        "remediation": "Narrow CIDR ranges to trusted networks; document exceptions explicitly.",
    },
    "NPG009": {
        "title": "Egress policy does not allow DNS",
        "severity": "warning",
        "description": (
            "Egress is restricted but no rule obviously permits DNS (TCP/UDP port 53) "
            "to any destination."
        ),
        "remediation": (
            "Add an egress rule allowing UDP/TCP port 53 to kube-dns/CoreDNS or trusted endpoints."
        ),
    },
    "NPG010": {
        "title": "Policy selects pods but has no policyTypes effect",
        "severity": "error",
        "description": (
            "Policy declares neither Ingress nor Egress in policyTypes and no sections are present."
        ),
        "remediation": "Declare policyTypes and at least one rule section.",
    },
    "NPG011": {
        "title": "Duplicate NetworkPolicy name within namespace",
        "severity": "error",
        "description": (
            "Two NetworkPolicy objects share the same namespace/name; behavior is ambiguous "
            "in review and risky in apply."
        ),
        "remediation": "Ensure NetworkPolicy names are unique per namespace.",
    },
    "NPG012": {
        "title": "NamespaceSelector empty matches all namespaces",
        "severity": "warning",
        "description": (
            "An empty namespaceSelector ({}) matches all namespaces, widening trust boundary."
        ),
        "remediation": "Use matchLabels to scope namespaces explicitly.",
    },
    "NPG013": {
        "title": "ipBlock except overlaps or is redundant",
        "severity": "warning",
        "description": (
            "ipBlock except entries should be valid subnets of the CIDR and not redundant."
        ),
        "remediation": "Validate CIDR/except relationships and remove redundant entries.",
    },
    "NPG014": {
        "title": "Port rule missing protocol defaults to TCP implicitly",
        "severity": "note",
        "description": "A port rule without protocol relies on Kubernetes defaulting to TCP.",
        "remediation": "Specify protocol explicitly (TCP/UDP/SCTP) for clarity.",
    },
    "NPG015": {
        "title": "Port rule allows any peer",
        "severity": "warning",
        "description": (
            "A rule constrains ports but not peers, allowing any source/destination on those ports."
        ),
        "remediation": "Add peer selectors or CIDR constraints to limit blast radius.",
    },
    "NPG016": {
        "title": "Rule section present but policyType missing",
        "severity": "error",
        "description": (
            "Ingress/egress rules exist but the corresponding policyType is not declared; "
            "Kubernetes will ignore the rules."
        ),
        "remediation": (
            "Add the missing type to policyTypes (e.g., include both Ingress and Egress)."
        ),
    },
}


def list_rules() -> list[dict[str, str]]:
    out = []
    for rid, meta in sorted(RULES.items()):
        out.append({"id": rid, **meta})
    return out


def _finding(
    policy: PolicyDoc, rule_id: str, message: str, evidence: dict[str, Any] | None = None
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=Severity(meta["severity"]),
        message=message,
        path=policy.path,
        resource=policy.resource_id,
        namespace=policy.namespace,
        line=policy.line,
        remediation=meta["remediation"],
        evidence=evidence or {},
    )


def _is_allow_all_peer_rule(rule: dict[str, Any], peer_key: str) -> bool:
    peers = rule.get(peer_key)
    ports = rule.get("ports")
    peers_empty = peers is None or (isinstance(peers, list) and len(peers) == 0)
    ports_empty = ports is None or (isinstance(ports, list) and len(ports) == 0)
    return peers_empty and ports_empty


def _iter_cidrs(rule: dict[str, Any], peer_key: str) -> list[tuple[str, list[str]]]:
    out: list[tuple[str, list[str]]] = []
    peers = rule.get(peer_key)
    if not isinstance(peers, list):
        return out
    for peer in peers:
        if not isinstance(peer, dict):
            continue
        ip_block = peer.get("ipBlock")
        if not isinstance(ip_block, dict):
            continue
        cidr = ip_block.get("cidr")
        excepts = ip_block.get("except") or []
        if isinstance(cidr, str):
            out.append((cidr, [e for e in excepts if isinstance(e, str)]))
    return out


def _is_world_cidr(cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return net.prefixlen == 0


def _has_dns_egress(policy: PolicyDoc) -> bool:
    for rule in policy.egress:
        ports = rule.get("ports")
        if not isinstance(ports, list) or not ports:
            # no ports constraint means all ports allowed (if peers allow) - counts as DNS allowed
            # but only when there is a peer spec or it's an allow-all handled elsewhere.
            peers = rule.get("to")
            if peers is None or (isinstance(peers, list) and len(peers) == 0):
                # allow-all egress rule covers DNS
                return True
            # peers constrained but ports unconstrained => DNS allowed to those peers
            return True
        for port in ports:
            if not isinstance(port, dict):
                continue
            p = port.get("port")
            proto = str(port.get("protocol", "TCP")).upper()
            if str(p) == "53" and proto in {"UDP", "TCP"}:
                return True
            # named port "dns" is a weak signal but accept
            if isinstance(p, str) and p.lower() == "dns":
                return True
    return False


def _validate_ip_block(
    policy: PolicyDoc, rule: dict[str, Any], peer_key: str, findings: list[Finding]
) -> None:
    for cidr, excepts in _iter_cidrs(rule, peer_key):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            findings.append(
                _finding(
                    policy,
                    "NPG013",
                    f"Invalid ipBlock CIDR '{cidr}' in {peer_key}.",
                    {"cidr": cidr},
                )
            )
            continue
        seen: list[ipaddress._BaseNetwork] = []
        for exc in excepts:
            try:
                exc_net = ipaddress.ip_network(exc, strict=False)
            except ValueError:
                findings.append(
                    _finding(
                        policy,
                        "NPG013",
                        f"Invalid ipBlock except CIDR '{exc}' under {cidr}.",
                        {"cidr": cidr, "except": exc},
                    )
                )
                continue
            if not _is_subnet(exc_net, net):
                findings.append(
                    _finding(
                        policy,
                        "NPG013",
                        f"ipBlock except '{exc}' is not within parent CIDR '{cidr}'.",
                        {"cidr": cidr, "except": exc},
                    )
                )
            for prev in seen:
                if _is_subnet(exc_net, prev) or _is_subnet(prev, exc_net) or exc_net == prev:
                    findings.append(
                        _finding(
                            policy,
                            "NPG013",
                            f"ipBlock except '{exc}' overlaps/redundant with '{prev}'.",
                            {"cidr": cidr, "except": exc, "overlaps_with": str(prev)},
                        )
                    )
                    break
            seen.append(exc_net)


def _is_subnet(a: ipaddress._BaseNetwork, b: ipaddress._BaseNetwork) -> bool:
    try:
        return a.subnet_of(b) and a != b  # type: ignore[arg-type]
    except TypeError:
        return False


def _has_empty_namespace_selector(peers: Any) -> bool:
    if not isinstance(peers, list):
        return False
    for peer in peers:
        if not isinstance(peer, dict):
            continue
        if "namespaceSelector" in peer:
            ns_sel = peer.get("namespaceSelector")
            if isinstance(ns_sel, dict) and not ns_sel.get("matchLabels") and not ns_sel.get(
                "matchExpressions"
            ):
                # empty selector {} matches all namespaces
                return True
    return False


def evaluate_policies(policies: list[PolicyDoc]) -> list[Finding]:
    findings: list[Finding] = []
    seen_names: dict[tuple[str, str], PolicyDoc] = {}

    for policy in policies:
        if not policy.name:
            findings.append(_finding(policy, "NPG001", "NetworkPolicy is missing metadata.name."))

        key = (policy.namespace, policy.name)
        if policy.name:
            if key in seen_names:
                findings.append(
                    _finding(
                        policy,
                        "NPG011",
                        (
                    f"Duplicate NetworkPolicy '{policy.name}' in namespace "
                    f"'{policy.namespace}'."
                ),
                        {"first_seen": seen_names[key].path},
                    )
                )
            else:
                seen_names[key] = policy

        # NPG002
        sel = policy.pod_selector
        if isinstance(sel, dict) and not sel.get("matchLabels") and not sel.get("matchExpressions"):
            # Empty selector {} (or absent) selects all pods - risky.
            findings.append(
                _finding(
                    policy,
                    "NPG002",
                    (
                        f"Policy '{policy.resource_id}' uses an empty podSelector and "
                        "applies to all pods in namespace."
                    ),
                )
            )

        raw_spec = policy.raw.get("spec") if isinstance(policy.raw.get("spec"), dict) else {}
        spec_has_policy_types = isinstance(raw_spec, dict) and "policyTypes" in raw_spec
        # NPG003
        if isinstance(raw_spec, dict) and not spec_has_policy_types:
            findings.append(
                _finding(
                    policy,
                    "NPG003",
                    (
                        f"Policy '{policy.resource_id}' omits policyTypes; "
                        "Kubernetes inference may be surprising."
                    ),
                )
            )

        ptypes = {p.strip() for p in policy.policy_types}
        has_ingress_type = "Ingress" in ptypes
        has_egress_type = "Egress" in ptypes

        # NPG016: rules present but missing corresponding declared type (when policyTypes declared)
        if spec_has_policy_types:
            if len(policy.ingress) > 0 and not has_ingress_type:
                findings.append(
                    _finding(
                        policy,
                        "NPG016",
                        (
                            f"Policy '{policy.resource_id}' has ingress rules but "
                            "policyTypes does not include Ingress."
                        ),
                    )
                )
            if len(policy.egress) > 0 and not has_egress_type:
                findings.append(
                    _finding(
                        policy,
                        "NPG016",
                        (
                            f"Policy '{policy.resource_id}' has egress rules but "
                            "policyTypes does not include Egress."
                        ),
                    )
                )

        # NPG010
        if not has_ingress_type and not has_egress_type:
            findings.append(
                _finding(
                    policy,
                    "NPG010",
                    f"Policy '{policy.resource_id}' declares no recognized policyTypes.",
                    {"policyTypes": policy.policy_types},
                )
            )

        # NPG004
        if has_ingress_type and len(policy.ingress) == 0:
            findings.append(
                _finding(
                    policy,
                    "NPG004",
                    (
                        f"Policy '{policy.resource_id}' declares Ingress but has no "
                        "ingress rules (default deny)."
                    ),
                )
            )

        # NPG005
        if has_egress_type and len(policy.egress) == 0:
            findings.append(
                _finding(
                    policy,
                    "NPG005",
                    (
                        f"Policy '{policy.resource_id}' declares Egress but has no "
                        "egress rules (default deny incl. DNS)."
                    ),
                )
            )

        # Ingress rules
        for idx, rule in enumerate(policy.ingress):
            if _is_allow_all_peer_rule(rule, "from"):
                findings.append(
                    _finding(
                        policy,
                        "NPG006",
                        (
                        f"Ingress rule #{idx} in '{policy.resource_id}' allows all "
                        "sources and all ports."
                    ),
                        {"rule_index": idx},
                    )
                )
            if _has_empty_namespace_selector(rule.get("from")):
                findings.append(
                    _finding(
                        policy,
                        "NPG012",
                        (
                            f"Ingress rule #{idx} in '{policy.resource_id}' uses an "
                            "empty namespaceSelector (all namespaces)."
                        ),
                        {"rule_index": idx},
                    )
                )
            for cidr, _excepts in _iter_cidrs(rule, "from"):
                if _is_world_cidr(cidr):
                    findings.append(
                        _finding(
                            policy,
                            "NPG008",
                            (
                        f"Ingress rule #{idx} in '{policy.resource_id}' allows "
                        f"CIDR {cidr} (world)."
                    ),
                            {"rule_index": idx, "cidr": cidr},
                        )
                    )
            _validate_ip_block(policy, rule, "from", findings)
            _check_ports(policy, rule, "ingress", idx, findings)

        # Egress rules
        for idx, rule in enumerate(policy.egress):
            if _is_allow_all_peer_rule(rule, "to"):
                findings.append(
                    _finding(
                        policy,
                        "NPG007",
                        (
                        f"Egress rule #{idx} in '{policy.resource_id}' allows all "
                        "destinations and all ports."
                    ),
                        {"rule_index": idx},
                    )
                )
            if _has_empty_namespace_selector(rule.get("to")):
                findings.append(
                    _finding(
                        policy,
                        "NPG012",
                        (
                            f"Egress rule #{idx} in '{policy.resource_id}' uses an "
                            "empty namespaceSelector (all namespaces)."
                        ),
                        {"rule_index": idx},
                    )
                )
            for cidr, _excepts in _iter_cidrs(rule, "to"):
                if _is_world_cidr(cidr):
                    findings.append(
                        _finding(
                            policy,
                            "NPG008",
                            (
                        f"Egress rule #{idx} in '{policy.resource_id}' allows "
                        f"CIDR {cidr} (world)."
                    ),
                            {"rule_index": idx, "cidr": cidr},
                        )
                    )
            _validate_ip_block(policy, rule, "to", findings)
            _check_ports(policy, rule, "egress", idx, findings)

        # NPG009
        if has_egress_type and len(policy.egress) > 0 and not _has_dns_egress(policy):
            findings.append(
                _finding(
                    policy,
                    "NPG009",
                    (
                        f"Policy '{policy.resource_id}' restricts egress but does not "
                        "appear to allow DNS (port 53)."
                    ),
                )
            )

    # stable ordering
    findings.sort(key=lambda f: f.sort_key())
    return findings


def _check_ports(
    policy: PolicyDoc, rule: dict[str, Any], direction: str, idx: int, findings: list[Finding]
) -> None:
    ports = rule.get("ports")
    if not isinstance(ports, list):
        return
    peer_key = "from" if direction == "ingress" else "to"
    peers = rule.get(peer_key)
    peers_missing = peers is None or (isinstance(peers, list) and len(peers) == 0)
    for pidx, port in enumerate(ports):
        if not isinstance(port, dict):
            continue
        if "protocol" not in port:
            findings.append(
                _finding(
                    policy,
                    "NPG014",
                    (
                        f"{direction.capitalize()} rule #{idx} port #{pidx} in "
                        f"'{policy.resource_id}' omits protocol (defaults to TCP)."
                    ),
                    {"rule_index": idx, "port_index": pidx, "port": port.get("port")},
                )
            )
        # NPG015: port constrained but peer is any - warn once per rule (pidx==0) to reduce noise
        if peers_missing and pidx == 0:
            findings.append(
                _finding(
                    policy,
                    "NPG015",
                    (
                        f"{direction.capitalize()} rule #{idx} in '{policy.resource_id}' "
                        "constrains ports but allows any peer."
                    ),
                    {"rule_index": idx, "port": port.get("port")},
                )
            )
