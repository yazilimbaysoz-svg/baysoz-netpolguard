"""CLI tests for baysoz-netpolguard.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json

from baysoz_netpolguard.cli import main


def test_version(capsys):
    # argparse version exits via SystemExit
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "baysoz-netpolguard" in out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_scan_json_output(write_manifest, capsys):
    p = write_manifest(
        "p.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: allow-all
          namespace: default
        spec:
          podSelector:
            matchLabels: {app: web}
          policyTypes: [Ingress]
          ingress:
            - {}
        """,
    )
    code = main(["scan", str(p), "--format", "json"])
    assert code == 1
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["tool"] == "baysoz-netpolguard"
    assert data["author"] == "Baysöz Labs"
    assert data["email"] == "baysozlabs@proton.me"
    assert data["summary"]["errors"] >= 1
    rule_ids = {f["rule_id"] for f in data["findings"]}
    assert "NPG006" in rule_ids


def test_scan_sarif_output(write_manifest, capsys):
    p = write_manifest(
        "p.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: web-deny
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: web}
          policyTypes: [Egress]
          egress:
            - to:
                - podSelector:
                    matchLabels: {app: db}
              ports:
                - protocol: TCP
                  port: 5432
        """,
    )
    code = main(["scan", str(p), "--format", "sarif", "--fail-on", "warning"])
    assert code == 1
    out = capsys.readouterr().out
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-netpolguard"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert any(r["ruleId"] == "NPG009" for r in run["results"])


def test_rules_command(capsys):
    code = main(["rules"])
    assert code == 0
    out = capsys.readouterr().out
    assert "NPG001" in out
    assert "Baysöz Labs" in out


def test_scan_clean_exit_zero(write_manifest, capsys):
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
              ports:
                - protocol: UDP
                  port: 53
                - protocol: TCP
                  port: 53
        """,
    )
    code = main(["scan", str(p), "--format", "text"])
    assert code == 0
    out = capsys.readouterr().out
    assert "PASS" in out
    assert "Baysöz Labs" in out


def test_fail_on_never(write_manifest, capsys):
    p = write_manifest(
        "bad.yaml",
        """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: bad
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: web}
          policyTypes: [Ingress]
          ingress:
            - {}
        """,
    )
    code = main(["scan", str(p), "--fail-on", "never"])
    assert code == 0
    capsys.readouterr()
