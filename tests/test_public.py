"""Public smoke tests for SPDX 3 element graphs."""

from __future__ import annotations

import pytest

from spdx3 import (
    STAGES,
    detect_cycles,
    evaluate_license,
    license_expr,
    link_relationships,
    parse_document,
    profile,
    run_sbom,
    spdx_id,
)


def element(ident, licence="MIT", kind="Package", name=None):
    return {"spdxId": ident, "type": kind, "name": name or ident, "license": licence}


def relationship(source, target, kind="DEPENDS_ON"):
    return {"from": source, "type": kind, "to": target}


def document(elements=None, relationships=None, name="demo"):
    return {
        "spdxVersion": "SPDX-3.0",
        "name": name,
        "elements": [element("SPDXRef-app"), element("SPDXRef-lib")]
        if elements is None
        else list(elements),
        "relationships": [relationship("SPDXRef-app", "SPDXRef-lib")]
        if relationships is None
        else list(relationships),
    }


def linked(document_value=None):
    return link_relationships(parse_document(document() if document_value is None else document_value))


def clear(document_value=None, policy="strict"):
    return evaluate_license(detect_cycles(linked(document_value)), policy)


def test_profile_and_element_identifiers():
    front = profile()
    assert front["version"] == "SPDX-3.0"
    assert front["licenses"] == ["MIT", "Apache-2.0", "BSD-3-Clause"]
    assert front["max_elements"] == 12 and front["max_relationships"] == 24
    assert front["stages"] == list(STAGES)
    assert spdx_id("SPDXRef-app") == "SPDXRef-app"
    assert spdx_id("SPDXRef-core.lib-2") == "SPDXRef-core.lib-2"
    for bad in ("SPDXRef-", "SPDXRef-a b", "spdxref-app", "core-app"):
        with pytest.raises(ValueError):
            spdx_id(bad)
    with pytest.raises(ValueError):
        profile("loose")


def test_duplicate_identifiers_and_relationships_are_refused():
    twice = document(elements=[element("SPDXRef-app"), element("SPDXRef-app")])
    with pytest.raises(ValueError):
        parse_document(twice)
    repeated = document(relationships=[relationship("SPDXRef-app", "SPDXRef-lib")] * 2)
    with pytest.raises(ValueError):
        parse_document(repeated)
    ok = parse_document(document())
    assert ok["state"] == "parsed" and ok["stages"] == ["parse"]


def test_dangling_and_self_references_stop_at_link():
    dangling = document(
        elements=[element("SPDXRef-app")],
        relationships=[relationship("SPDXRef-app", "SPDXRef-ghost")],
    )
    with pytest.raises(ValueError):
        linked(dangling)
    self_edge = document(relationships=[relationship("SPDXRef-app", "SPDXRef-app")])
    with pytest.raises(ValueError):
        linked(self_edge)
    bound = linked()
    assert bound["state"] == "linked" and bound["stages"] == ["parse", "link"]


def test_license_expressions_are_canonical():
    assert license_expr("MIT") == "MIT"
    assert license_expr("MIT AND MIT") == "MIT"
    assert license_expr("MIT OR GPL-3.0 AND Apache-2.0") == "Apache-2.0 AND GPL-3.0 OR MIT"
    assert license_expr("Apache-2.0 AND MIT") == license_expr("MIT AND Apache-2.0")
    for bad in ("", "MIT AND", "MIT OR", "MIT,Apache-2.0", "MIT (OR) Apache-2.0"):
        with pytest.raises(ValueError):
            license_expr(bad)


def test_license_choice_and_unknown_marks():
    chosen = document(elements=[element("SPDXRef-app", "MIT OR GPL-3.0")], relationships=[])
    assert clear(chosen)["allowed"] == ["SPDXRef-app"]
    both = document(elements=[element("SPDXRef-app", "MIT AND GPL-3.0")], relationships=[])
    with pytest.raises(ValueError):
        clear(both)
    unknown = document(elements=[element("SPDXRef-app", "NOASSERTION")], relationships=[])
    with pytest.raises(ValueError):
        clear(unknown)
    relaxed = clear(unknown, "relaxed")
    assert relaxed["allowed"] == ["SPDXRef-app"]
    assert relaxed["unknown"] == ["SPDXRef-app"]
