"""YAML manifest loader for Kubernetes NetworkPolicy documents.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import PolicyDoc


def _iter_yaml_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    files: list[Path] = []
    for ext in ("*.yaml", "*.yml"):
        files.extend(root.rglob(ext))
    return sorted(set(files))


def _doc_line_map(text: str) -> list[int]:
    # Approximate: record start line (1-based) of each YAML document separator.
    lines = text.splitlines()
    starts = [1]
    for i, line in enumerate(lines, start=1):
        if line.strip() == "---" and i != 1:
            starts.append(i + 1)
    return starts


def _normalize_policy_types(
    spec: dict[str, Any], raw_ingress: Any, raw_egress: Any
) -> list[str]:
    declared = spec.get("policyTypes")
    if isinstance(declared, list):
        return [str(x) for x in declared]
    # Kubernetes inference: ingress present => Ingress; egress present => Egress.
    # If neither present but it's a NetworkPolicy, K8s treats as Ingress-only historically,
    # but we keep inference explicit for linting.
    inferred: list[str] = []
    if raw_ingress is not None:
        inferred.append("Ingress")
    if raw_egress is not None:
        inferred.append("Egress")
    if not inferred:
        inferred.append("Ingress")
    return inferred


def load_policies(path: str | Path) -> tuple[list[PolicyDoc], list[Path], list[str]]:
    """Load NetworkPolicy documents from a file or directory.

    Returns (policies, files_scanned, parse_errors).
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")

    files = _iter_yaml_files(root)
    policies: list[PolicyDoc] = []
    errors: list[str] = []

    for file_path in files:
        text = file_path.read_text(encoding="utf-8")
        doc_starts = _doc_line_map(text)
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            errors.append(f"{file_path}: YAML parse error: {exc}")
            continue

        for idx, doc in enumerate(docs):
            if not isinstance(doc, dict):
                continue
            kind = str(doc.get("kind", ""))
            if kind != "NetworkPolicy":
                continue
            metadata = doc.get("metadata") or {}
            spec = doc.get("spec") or {}
            if not isinstance(metadata, dict) or not isinstance(spec, dict):
                errors.append(f"{file_path}: malformed NetworkPolicy document at index {idx}")
                continue
            name = str(metadata.get("name", "")).strip()
            namespace = str(metadata.get("namespace", "default")).strip() or "default"
            pod_selector = spec.get("podSelector")
            if not isinstance(pod_selector, dict):
                pod_selector = {}
            raw_ingress = spec.get("ingress")
            raw_egress = spec.get("egress")
            ingress = raw_ingress if isinstance(raw_ingress, list) else []
            egress = raw_egress if isinstance(raw_egress, list) else []
            policy_types = _normalize_policy_types(spec, raw_ingress, raw_egress)
            line = doc_starts[idx] if idx < len(doc_starts) else 1
            policies.append(
                PolicyDoc(
                    path=str(file_path),
                    index=idx,
                    raw=doc,
                    name=name,
                    namespace=namespace,
                    pod_selector=pod_selector,
                    policy_types=policy_types,
                    ingress=[r for r in ingress if isinstance(r, dict)],
                    egress=[r for r in egress if isinstance(r, dict)],
                    line=line,
                )
            )
    return policies, files, errors
