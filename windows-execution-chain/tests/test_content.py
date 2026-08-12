"""Assertions about the pack's shipped content.

These moved here from the source deployment automation's tests when the pack
took ownership of the XSLTs. They travel with the pack so a consumer who copies
it into another repo keeps the guarantees.
"""

import json
from pathlib import Path

import pytest

CONTENT = Path(__file__).resolve().parents[1] / "content"
MANIFEST = Path(__file__).resolve().parents[1] / "pack.yml"

EVENTS_NS = "event-logging:3"
SCHEMA_VERSION = "3.4.2"


def _xslts():
    return sorted(CONTENT.rglob("*.xsl"))


def _manifest_documents():
    """Parse pack.yml without a YAML dependency — the tool is stdlib-only."""
    docs, current = [], None
    for line in MANIFEST.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("- name:") and line.startswith("  - name:"):
            current = {"name": stripped.split(":", 1)[1].strip()}
            docs.append(current)
        elif current is not None and stripped.startswith(("type:", "uuid:")):
            key, value = stripped.split(":", 1)
            current[key.strip()] = value.strip()
        elif stripped and not line.startswith(" "):
            current = None
    return [d for d in docs if "uuid" in d]


class TestShippedXslts:
    def test_the_pack_ships_three_translations(self):
        assert len(_xslts()) == 3

    @pytest.mark.parametrize("name", ["SECURITY_EVENTS", "POWERSHELL_EVENTS", "PROCTREE_STATE"])
    def test_each_expected_translation_is_present(self, name):
        assert any(name in p.name for p in _xslts()), name

    def test_the_event_translations_target_the_pinned_schema(self):
        """The two event translations emit event-logging:3.

        The proctree loader is excluded on purpose: it is a state_loader that
        writes plan-b:2 into the ancestry store, not an event stream.
        """
        for xslt in _xslts():
            if "PROCTREE" in xslt.name:
                continue
            text = xslt.read_text()
            assert f'xmlns="{EVENTS_NS}"' in text, xslt.name
            assert SCHEMA_VERSION in text, xslt.name

    def test_the_ancestry_loader_targets_the_plan_b_schema(self):
        text = next(p for p in _xslts() if "PROCTREE" in p.name).read_text()
        assert 'xmlns="plan-b:2"' in text

    def test_the_powershell_translation_emits_the_execution_context_taxonomy(self):
        """The pack's reason to exist: attribution, not just normalisation.

        Two emission forms are in play — a literal Data element, and the
        named-data template invoked with select="'<Name>'" — so both count.
        """
        text = next(p for p in _xslts() if "POWERSHELL" in p.name).read_text()
        for name in ("ExecutionContext", "ExecutionInitiator", "ExecutionMechanism",
                     "ParentProcessId", "ParentCommand", "ScriptBlockId"):
            assert f'Name="{name}"' in text or f"'{name}'" in text, name

    def test_the_powershell_translation_looks_up_the_ancestry_store(self):
        text = next(p for p in _xslts() if "POWERSHELL" in p.name).read_text()
        assert "stroom:lookup" in text
        assert "proctree" in text


class TestManifestMatchesContent:
    def test_every_manifest_document_is_present_in_the_tree(self):
        for doc in _manifest_documents():
            matches = list(CONTENT.rglob(f"*.{doc['type']}.{doc['uuid']}.node"))
            assert matches, f"{doc['name']} ({doc['uuid']}) is declared but not shipped"

    def test_every_shipped_document_is_declared_in_the_manifest(self):
        declared = {d["uuid"] for d in _manifest_documents()}
        for node in CONTENT.rglob("*.node"):
            uuid = node.name[: -len(node.suffix)].rsplit(".", 1)[-1]
            doc_type = node.name[: -len(node.suffix)].rsplit(".", 2)[-2]
            if doc_type == "Folder":
                continue  # the pack's own root, not a contract document
            assert uuid in declared, f"{node.name} is shipped but not in pack.yml"

    def test_the_manifest_declares_the_nine_contract_documents(self):
        assert len(_manifest_documents()) == 9

    def test_every_meta_uuid_agrees_with_its_filename(self):
        for meta in CONTENT.rglob("*.meta"):
            uuid = meta.name[: -len(meta.suffix)].rsplit(".", 1)[-1]
            assert json.loads(meta.read_text())["uuid"] == uuid, meta.name
