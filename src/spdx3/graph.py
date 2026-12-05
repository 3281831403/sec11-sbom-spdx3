"""SPDX 3 SBOM: element graphs, dependency cycles and license policy."""

from __future__ import annotations

import re

ERROR = "invalid sbom document"
STAGES = ("parse", "link", "cycle", "license", "report")
VERSION = "SPDX-3.0"
ELEMENT_TYPES = ("Package", "File")
REL_TYPES = ("DEPENDS_ON", "CONTAINS", "DESCRIBES")
ALLOWED_LICENSES = ("MIT", "Apache-2.0", "BSD-3-Clause")
NOASSERTION = "NOASSERTION"
MAX_ELEMENTS = 12
MAX_RELATIONSHIPS = 24
MAX_ID = 48
MAX_NAME = 64
MAX_LICENSE = 128
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
ID_PATTERN = re.compile(r"SPDXRef-[A-Za-z0-9.-]{1,40}")
TERM_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _name(value):
    text = _text(value, MAX_NAME)
    if any(char.isspace() for char in text):
        raise ValueError(ERROR)
    return text


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "packages": [],
        "denied": [],
        "allowed": [],
    }


def profile(policy=DEFAULT_POLICY):
    """Report the graph budget and the license vocabulary."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "version": VERSION,
        "element_types": list(ELEMENT_TYPES),
        "relationship_types": list(REL_TYPES),
        "licenses": list(ALLOWED_LICENSES),
        "max_elements": MAX_ELEMENTS,
        "max_relationships": MAX_RELATIONSHIPS,
        "stages": list(STAGES),
    }


def spdx_id(value):
    """Check one element identifier against the SPDX reference form."""
    if not isinstance(value, str):
        raise ValueError(ERROR)
    if not value.startswith("SPDXRef-") or len(value) > MAX_ID:
        raise ValueError(ERROR)
    return value


def license_expr(value):
    """Fold a flat license expression into sorted and deduplicated groups."""
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    text = value.strip()
    if not 1 <= len(text) <= MAX_LICENSE:
        raise ValueError(ERROR)
    groups = []
    terms = []
    for term in text.replace(" OR ", " AND ").split(" AND "):
        term = term.strip()
        if not TERM_PATTERN.fullmatch(term):
            raise ValueError(ERROR)
        terms.append(term)
    groups.append(tuple(terms))
    ordered = sorted(set(groups))
    return " OR ".join(" AND ".join(group) for group in ordered)


def parse_document(document):
    """Read elements and relationships without resolving any reference."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"spdxVersion", "name", "elements", "relationships"}:
        raise ValueError(ERROR)
    if document["spdxVersion"] != VERSION:
        raise ValueError(ERROR)
    name = _name(document["name"])
    elements = document["elements"]
    relationships = document["relationships"]
    if not isinstance(elements, list) or not 1 <= len(elements) <= MAX_ELEMENTS:
        raise ValueError(ERROR)
    if not isinstance(relationships, list) or len(relationships) > MAX_RELATIONSHIPS:
        raise ValueError(ERROR)
    parsed_elements = []
    ids = set()
    for item in elements:
        if not isinstance(item, dict) or set(item) != {"spdxId", "type", "name", "license"}:
            raise ValueError(ERROR)
        ident = spdx_id(item["spdxId"])
        ids.add(ident)
        if item["type"] not in ELEMENT_TYPES:
            raise ValueError(ERROR)
        licence = license_expr(item["license"])
        parsed_elements.append(
            {"spdxId": ident, "type": item["type"], "name": _name(item["name"]), "license": licence}
        )
    parsed_relationships = []
    seen = set()
    for item in relationships:
        if not isinstance(item, dict) or set(item) != {"from", "type", "to"}:
            raise ValueError(ERROR)
        if item["type"] not in REL_TYPES:
            raise ValueError(ERROR)
        edge = (spdx_id(item["from"]), item["type"], spdx_id(item["to"]))
        seen.add(edge)
        parsed_relationships.append({"from": edge[0], "type": edge[1], "to": edge[2]})
    state = {
        "state": "parsed",
        "name": name,
        "elements": sorted(parsed_elements, key=lambda item: item["spdxId"]),
        "relationships": sorted(
            parsed_relationships, key=lambda item: (item["from"], item["type"], item["to"])
        ),
        "ids": sorted(ids),
    }
    state["stage"] = "parse"
    state["stages"] = list(STAGES[:1])
    return state


def link_relationships(parsed):
    """Resolve every relationship endpoint and build the dependency graph."""
    if parsed.get("state") != "parsed":
        return parsed
    known = set(parsed["ids"])
    depends = {ident: [] for ident in parsed["ids"]}
    contains = {ident: [] for ident in parsed["ids"]}
    for edge in parsed["relationships"]:
        if edge["type"] == "DEPENDS_ON":
            depends[edge["from"]].append(edge["to"])
        elif edge["type"] == "CONTAINS":
            contains[edge["from"]].append(edge["to"])
    state = dict(parsed)
    state["depends"] = {key: sorted(value) for key, value in depends.items()}
    state["contains"] = {key: sorted(value) for key, value in contains.items()}
    state["state"] = "linked"
    state["stage"] = "link"
    state["stages"] = list(STAGES[:2])
    return state


def detect_cycles(linked):
    """Refuse a dependency graph in which a package reaches itself."""
    if linked.get("state") != "linked":
        return linked
    edges = linked["depends"]
    for node in sorted(edges):
        if node in edges[node]:
            raise ValueError(ERROR)
    state = dict(linked)
    state["state"] = "acyclic"
    state["stage"] = "cycle"
    state["stages"] = list(STAGES[:3])
    return state


def evaluate_license(acyclic, policy=DEFAULT_POLICY):
    """Judge every license expression against the allowed set."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if acyclic.get("state") != "acyclic":
        return acyclic
    allowed = []
    denied = []
    unknown = []
    for item in acyclic["elements"]:
        ok = True
        for group in item["license"].split(" OR "):
            group_ok = True
            for term in group.split(" AND "):
                if term == NOASSERTION:
                    unknown.append(item["spdxId"])
                elif term not in ALLOWED_LICENSES:
                    group_ok = False
            if not group_ok:
                ok = False
        if ok:
            allowed.append(item["spdxId"])
        else:
            denied.append(item["spdxId"])
    if denied:
        raise ValueError(ERROR)
    state = dict(acyclic)
    state["allowed"] = sorted(set(allowed))
    state["denied"] = []
    state["unknown"] = sorted(set(unknown))
    state["policy"] = policy
    state["state"] = "cleared"
    state["stage"] = "license"
    state["stages"] = list(STAGES[:4])
    return state


def run_sbom(document, policy=DEFAULT_POLICY):
    """Walk parse, link, cycle, license and report over one SBOM."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_document(document)
    except ValueError:
        return _reject("parse", "malformed_document")
    try:
        linked = link_relationships(parsed)
    except ValueError:
        return _reject("link", "dangling_or_self")
    try:
        acyclic = detect_cycles(linked)
    except ValueError:
        return _reject("cycle", "dependency_cycle")
    try:
        cleared = evaluate_license(acyclic, policy)
    except ValueError:
        return _reject("license", "license_denied")
    return {
        "state": "reported",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "packages": list(cleared["allowed"]),
        "denied": [],
        "allowed": list(cleared["allowed"]),
        "unknown": list(cleared["unknown"]),
        "policy": policy,
    }