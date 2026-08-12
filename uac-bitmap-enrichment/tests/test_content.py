"""Assertions about the pack's shipped content.

The frozen splitter regex is executed against the shipped TSV, and the TSV is
checked against the UserAccountControl spec — machine validation of the
snippets, not eyeball validation. Stdlib only, matching packtool.py.
"""

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

PACK = Path(__file__).resolve().parents[1]
CONTENT = PACK / "content"
TSV = PACK / "data" / "uac-bitmap.tsv"

# Bit positions defined by the Microsoft UserAccountControl table; the gaps
# (2, 10, 14, 15, 25) are undefined bits and deliberately absent.
EXPECTED_POSITIONS = sorted(
    [0, 1, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13]
    + [16, 17, 18, 19, 20, 21, 22, 23, 24, 26]
)


def _doc(pattern):
    matches = sorted(CONTENT.rglob(pattern))
    assert len(matches) == 1, f"expected exactly one {pattern}, got {matches}"
    return matches[0]


def _tsv_rows():
    lines = TSV.read_text().splitlines()
    return lines[0], lines[1:]


def _splitter_regex():
    """The pattern frozen inside the shipped TextConverter payload."""
    body = _doc("UAC_BITMAP_SPLITTER.TextConverter.*.txt").read_text()
    root = ET.fromstring(body)
    regexes = root.iter("{data-splitter:3}regex")
    patterns = [r.get("pattern") for r in regexes]
    assert len(patterns) == 1
    return re.compile(patterns[0])


class TestTsv:
    def test_every_data_row_has_at_least_two_tab_delimited_columns(self):
        _, rows = _tsv_rows()
        assert rows and all(len(r.split("\t")) >= 2 for r in rows)

    def test_positions_are_unique_and_match_the_uac_spec(self):
        _, rows = _tsv_rows()
        positions = [int(r.split("\t")[0]) for r in rows]
        assert positions == sorted(set(positions)) == EXPECTED_POSITIONS

    def test_hex_column_is_two_to_the_bit_position(self):
        """Dimensional check: the documentation column must agree with the key."""
        _, rows = _tsv_rows()
        for row in rows:
            position, _flag, hex_value = row.split("\t")
            assert int(hex_value, 16) == 2 ** int(position), row


class TestSplitter:
    def test_the_frozen_regex_matches_every_data_row(self):
        regex = _splitter_regex()
        _, rows = _tsv_rows()
        for row in rows:
            match = regex.match(row)
            assert match, row
            position, flag = match.group(1), match.group(2)
            assert position == row.split("\t")[0]
            assert flag == row.split("\t")[1]

    def test_the_frozen_regex_skips_the_header_row(self):
        header, _ = _tsv_rows()
        assert _splitter_regex().match(header) is None


class TestReferenceXslt:
    def test_reads_records_2_and_emits_the_uac_bitmap_map(self):
        body = _doc("UAC_BITMAP_REFERENCE_XSLT.XSLT.*.xsl").read_text()
        root = ET.fromstring(body)
        assert root.get("xpath-default-namespace") == "records:2"
        maps = {m.text for m in root.iter("{reference-data:2}map")}
        assert maps == {"UAC_BITMAP"}


class TestPipeline:
    def test_entities_point_at_the_shipped_documents(self):
        body = json.loads(_doc("UAC_BITMAP_REFERENCE_PIPELINE.Pipeline.*.json").read_text())
        entities = {
            p["value"]["entity"]["type"]: p["value"]["entity"]["uuid"]
            for p in body["properties"]["add"]
            if "entity" in p["value"]
        }
        assert entities["TextConverter"] in _doc("UAC_BITMAP_SPLITTER.TextConverter.*.txt").name
        assert entities["XSLT"] in _doc("UAC_BITMAP_REFERENCE_XSLT.XSLT.*.xsl").name

    def test_links_form_the_reference_loader_chain(self):
        body = json.loads(_doc("UAC_BITMAP_REFERENCE_PIPELINE.Pipeline.*.json").read_text())
        links = [(l["from"], l["to"]) for l in body["links"]["add"]]
        assert links == [("dsParser", "xsltFilter"), ("xsltFilter", "referenceDataFilter")]
