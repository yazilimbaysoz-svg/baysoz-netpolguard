"""Rule-level tests for baysoz-netpolguard.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_netpolguard.engine import scan_path


def _rule_ids(result) -> set[str]:
    return {f.rule_id for f in result.findings}


def test_clean_policy_has_no_errors(write_manifest):
    p = write_manifest(
        "clean.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: api-allow
          namespace: prod
        spec:
          podSelector:
            matchLabels:
              app: api
          policyTypes:
            - Ingress
            - Egress
          ingress:
            - from:
                - podSelector:
                    matchLabels:
                      app: frontend
              ports:
                - protocol: TCP
                  port: 8080
          egress:
            - to:
                - namespaceSelector:
                    matchLabels:
                      kubernetes.io/metadata.name: kube-system
                  podSelector:
                    matchLabels:
                      k8s-app: kube-dns
              ports:
                - protocol: UDP
                  port: 53
                - protocol: TCP
                  port: 53
        """,
    )
    result = scan_path(p)
    assert result.ok
    assert "NPG006" not in _rule_ids(result)
    assert "NPG007" not in _rule_ids(result)
    assert "NPG009" not in _rule_ids(result)


def test_allow_all_ingress_detected(write_manifest):
    p = write_manifest(
        "allow-all.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: allow-all
          namespace: default
        spec:
          podSelector:
            matchLabels:
              app: web
          policyTypes: [Ingress]
          ingress:
            - {}
        """,
    )
    result = scan_path(p)
    assert "NPG006" in _rule_ids(result)
    assert not result.ok


def test_allow_all_egress_detected(write_manifest):
    p = write_manifest(
        "egress-all.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: egress-all
          namespace: default
        spec:
          podSelector:
            matchLabels:
              app: web
          policyTypes: [Egress]
          egress:
            - {}
        """,
    )
    result = scan_path(p)
    ids = _rule_ids(result)
    assert "NPG007" in ids
    assert "NPG009" not in ids  # allow-all egress covers DNS


def test_missing_dns_on_restricted_egress(write_manifest):
    p = write_manifest(
        "no-dns.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: no-dns
          namespace: prod
        spec:
          podSelector:
            matchLabels:
              app: api
          policyTypes: [Egress]
          egress:
            - to:
                - podSelector:
                    matchLabels:
                      app: db
              ports:
                - protocol: TCP
                  port: 5432
        """,
    )
    result = scan_path(p)
    assert "NPG009" in _rule_ids(result)


def test_world_cidr_detected(write_manifest):
    p = write_manifest(
        "world.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: world
          namespace: prod
        spec:
          podSelector:
            matchLabels:
              app: api
          policyTypes: [Ingress]
          ingress:
            - from:
                - ipBlock:
                    cidr: 0.0.0.0/0
              ports:
                - protocol: TCP
                  port: 443
        """,
    )
    result = scan_path(p)
    assert "NPG008" in _rule_ids(result)


def test_empty_pod_selector_warns(write_manifest):
    p = write_manifest(
        "empty-sel.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: deny-all
          namespace: prod
        spec:
          podSelector: {}
          policyTypes: [Ingress]
        """,
    )
    result = scan_path(p)
    assert "NPG002" in _rule_ids(result)
    assert "NPG004" in _rule_ids(result)


def test_duplicate_policy_name_detected(write_manifest, tmp_path):
    import textwrap

    content = textwrap.dedent(
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: same
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: a}
          policyTypes: [Ingress]
          ingress:
            - from:
                - podSelector:
                    matchLabels: {app: b}
              ports:
                - protocol: TCP
                  port: 80
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: same
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: c}
          policyTypes: [Ingress]
          ingress:
            - from:
                - podSelector:
                    matchLabels: {app: d}
              ports:
                - protocol: TCP
                  port: 80
        """
    )
    p = tmp_path / "dupe.yaml"
    p.write_text(content, encoding="utf-8")
    result = scan_path(p)
    assert "NPG011" in _rule_ids(result)


def test_missing_policy_types_warns(write_manifest):
    p = write_manifest(
        "no-ptype.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: no-type
          namespace: prod
        spec:
          podSelector:
            matchLabels:
              app: api
          ingress:
            - from:
                - podSelector:
                    matchLabels:
                      app: web
              ports:
                - protocol: TCP
                  port: 80
        """,
    )
    result = scan_path(p)
    assert "NPG003" in _rule_ids(result)


def test_policy_type_mismatch(write_manifest):
    p = write_manifest(
        "mismatch.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: mismatch
          namespace: prod
        spec:
          podSelector:
            matchLabels:
              app: api
          policyTypes: [Ingress]
          egress:
            - to:
                - podSelector:
                    matchLabels:
                      app: db
              ports:
                - protocol: TCP
                  port: 5432
        """,
    )
    result = scan_path(p)
    assert "NPG016" in _rule_ids(result)


def test_invalid_ipblock_except(write_manifest):
    p = write_manifest(
        "badcidr.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: bad
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: api}
          policyTypes: [Egress]
          egress:
            - to:
                - ipBlock:
                    cidr: 10.0.0.0/24
                    except:
                      - 192.168.1.0/24
              ports:
                - protocol: TCP
                  port: 443
        """,
    )
    result = scan_path(p)
    assert "NPG013" in _rule_ids(result)


def test_empty_namespace_selector_warns(write_manifest):
    p = write_manifest(
        "ns-empty.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: ns-any
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: api}
          policyTypes: [Ingress]
          ingress:
            - from:
                - namespaceSelector: {}
              ports:
                - protocol: TCP
                  port: 80
        """,
    )
    result = scan_path(p)
    assert "NPG012" in _rule_ids(result)


def test_port_without_protocol_note(write_manifest):
    p = write_manifest(
        "no-proto.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: proto
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: api}
          policyTypes: [Ingress]
          ingress:
            - from:
                - podSelector:
                    matchLabels: {app: web}
              ports:
                - port: 80
        """,
    )
    result = scan_path(p)
    assert "NPG014" in _rule_ids(result)


def test_parse_error_reported(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("kind: NetworkPolicy\nmetadata: [\n", encoding="utf-8")
    result = scan_path(bad)
    assert "NPG000" in _rule_ids(result)
    assert not result.ok
