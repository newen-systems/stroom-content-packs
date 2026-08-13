"""Unit tests for the content-pack tool.

The tool is the only thing standing between a live Stroom export and a
committed, reviewable pack. Three behaviours are pinned here because getting
them wrong is silent: a ``.node`` still pointing at the folder it was exported
from (which plants that folder in a consumer's explorer), a ``.meta`` stripped
of its ``version`` token — which does not remove churn but creates it, since
Stroom then reports every document as changed on every import — and the
canonical Stroom 7.13 export form (complete Feed fields, Jackson rendering,
trailing newlines), which is what makes the pack's first bidirectional GitRepo
sync produce zero no-op diffs.
"""

import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import packtool  # noqa: E402


class TestNodePathMatches:
    ROOT = "Windows_Execution_Chain.Folder.abc"

    def test_accepts_a_node_whose_path_matches_its_directory(self):
        node = "name=F\npath=/Windows Execution Chain/F\ntype=Feed\nuuid=u\nversion=V2\n"
        assert packtool.node_path_matches(node, self.ROOT)

    def test_rejects_a_node_left_pointing_at_the_old_folder(self):
        node = "name=F\npath=/Example/Windows Hosts/F\ntype=Feed\nuuid=u\nversion=V2\n"
        assert not packtool.node_path_matches(node, self.ROOT)

    def test_accepts_the_folder_document_itself(self):
        node = "name=Windows Execution Chain\npath=/Windows Execution Chain\ntype=Folder\nuuid=abc\n"
        assert packtool.node_path_matches(node, self.ROOT)

    def test_a_node_without_a_path_key_does_not_match(self):
        assert not packtool.node_path_matches("name=F\ntype=Feed\n", self.ROOT)


def _write_meta(path, obj):
    """Write ``obj`` as a canonical .meta so fixtures pass canonical checks."""
    path.write_text(packtool.render_meta(obj))


class TestVerify:
    def _good(self, tmp_path):
        root = tmp_path / "Windows_Execution_Chain.Folder.abc"
        root.mkdir()
        (root / "F.Feed.u1.node").write_text(
            "name=F\npath=/Windows Execution Chain/F\ntype=Feed\nuuid=u1\n"
        )
        _write_meta(
            root / "F.Feed.u1.meta",
            {"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"},
        )
        return tmp_path

    def test_a_clean_tree_has_no_problems(self, tmp_path):
        assert packtool.verify_tree(self._good(tmp_path)) == []

    def test_a_node_without_a_meta_is_a_problem(self, tmp_path):
        content = self._good(tmp_path)
        next(content.rglob("*.meta")).unlink()
        assert any("meta" in p for p in packtool.verify_tree(content))

    def test_a_folder_document_needs_no_meta(self, tmp_path):
        """Stroom exports Folder documents as a bare .node — there is no .meta.

        Treating that as malformed would fail every pack, since a pack always
        ships its own root folder.
        """
        content = self._good(tmp_path)
        (content / "Windows_Execution_Chain.Folder.abc.node").write_text(
            "name=Windows Execution Chain\npath=/Windows Execution Chain\n"
            "type=Folder\nuuid=abc\nversion=V2\n"
        )
        assert packtool.verify_tree(content) == []

    def test_a_missing_version_token_is_a_problem(self, tmp_path):
        """Stripping version does not remove churn — it creates it.

        Stroom compares the incoming version against the stored one, so a pack
        without it reports updatedFieldList ["version"] for every document and
        rewrites all of its content on every import.
        """
        content = self._good(tmp_path)
        meta = next(content.rglob("*.meta"))
        _write_meta(meta, {"type": "Feed", "uuid": "u1", "name": "F"})
        assert any("version" in p for p in packtool.verify_tree(content))

    def test_a_uuid_disagreeing_with_the_filename_is_a_problem(self, tmp_path):
        content = self._good(tmp_path)
        meta = next(content.rglob("*.meta"))
        _write_meta(meta, {"type": "Feed", "uuid": "WRONG", "name": "F", "version": "v1"})
        assert any("uuid" in p for p in packtool.verify_tree(content))

    def test_a_stale_folder_path_is_a_problem(self, tmp_path):
        content = self._good(tmp_path)
        node = next(content.rglob("*.node"))
        node.write_text("name=F\npath=/Example/Windows Hosts/F\ntype=Feed\nuuid=u1\n")
        assert any("path" in p for p in packtool.verify_tree(content))

    def test_a_non_canonical_meta_is_a_problem(self, tmp_path):
        """A compact-JSON .meta is the seed of a no-op diff on first sync."""
        content = self._good(tmp_path)
        meta = next(content.rglob("*.meta"))
        meta.write_text(
            json.dumps({"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"})
            + "\n"
        )
        assert any("canonical" in p for p in packtool.verify_tree(content))

    def test_a_missing_trailing_newline_is_a_problem(self, tmp_path):
        content = self._good(tmp_path)
        root = next(iter(content.iterdir()))
        (root / "F.Feed.u1.xsl").write_text("<xsl:stylesheet/>")
        problems = packtool.verify_tree(content)
        assert any("newline" in p for p in problems)


class TestFmt:
    CANONICAL_FEED = (
        "{\n"
        '  "type" : "Feed",\n'
        '  "uuid" : "u1",\n'
        '  "name" : "F",\n'
        '  "version" : "v1",\n'
        '  "classification" : "",\n'
        '  "contextEncoding" : "UTF-8",\n'
        '  "dataFormat" : "",\n'
        '  "contextFormat" : "",\n'
        '  "schema" : "",\n'
        '  "schemaVersion" : "",\n'
        '  "volumeGroup" : "Default Volume Group"\n'
        "}\n"
    )

    def _tree(self, tmp_path):
        root = tmp_path / "Windows_Execution_Chain.Folder.abc"
        root.mkdir()
        (root / "F.Feed.u1.node").write_text(
            "name=F\npath=/Windows Execution Chain/F\ntype=Feed\nuuid=u1\n"
        )
        return root

    def test_completes_a_feed_meta_in_stroom_field_order(self, tmp_path):
        root = self._tree(tmp_path)
        meta = root / "F.Feed.u1.meta"
        meta.write_text(
            json.dumps({"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"})
        )
        packtool.fmt_tree(tmp_path)
        assert meta.read_text() == self.CANONICAL_FEED

    def test_appends_exactly_one_trailing_newline_to_bodies(self, tmp_path):
        root = self._tree(tmp_path)
        _write_meta(root / "F.Feed.u1.meta",
                    {"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"})
        body = root / "F.Feed.u1.xsl"
        body.write_text("<xsl:stylesheet/>")
        packtool.fmt_tree(tmp_path)
        assert body.read_text() == "<xsl:stylesheet/>\n"

    def test_fmt_is_idempotent(self, tmp_path):
        root = self._tree(tmp_path)
        (root / "F.Feed.u1.meta").write_text(
            json.dumps({"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"})
        )
        assert packtool.fmt_tree(tmp_path) != []
        assert packtool.fmt_tree(tmp_path) == []

    def test_fmt_then_verify_is_clean(self, tmp_path):
        root = self._tree(tmp_path)
        (root / "F.Feed.u1.meta").write_text(
            json.dumps({"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"})
        )
        packtool.fmt_tree(tmp_path)
        assert packtool.verify_tree(tmp_path) == []

    def test_non_feed_meta_keeps_its_fields_untouched(self, tmp_path):
        root = self._tree(tmp_path)
        (root / "F.Feed.u1.meta").write_text(
            json.dumps({"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"})
        )
        (root / "X.XSLT.u2.node").write_text(
            "name=X\npath=/Windows Execution Chain/X\ntype=XSLT\nuuid=u2\n"
        )
        meta = root / "X.XSLT.u2.meta"
        meta.write_text(
            json.dumps({"type": "XSLT", "uuid": "u2", "name": "X", "version": "v2"})
        )
        packtool.fmt_tree(tmp_path)
        assert meta.read_text() == (
            "{\n"
            '  "type" : "XSLT",\n'
            '  "uuid" : "u2",\n'
            '  "name" : "X",\n'
            '  "version" : "v2"\n'
            "}\n"
        )

    def test_jackson_rendering_of_nested_and_empty_containers(self):
        rendered = packtool._jackson_dumps(
            {"a": {"b": [1, 2], "c": {}}, "d": []}
        )
        assert rendered == (
            "{\n"
            '  "a" : {\n'
            '    "b" : [ 1, 2 ],\n'
            '    "c" : { }\n'
            "  },\n"
            '  "d" : [ ]\n'
            "}"
        )

    def test_jackson_arrays_do_not_add_an_indent_level(self):
        """Array-of-objects renders as Stroom exports pipeline JSON: the item
        object's keys sit one level inside the array's parent key and `}, {`
        aligns with it (verified against a live 7.13 GitRepo push)."""
        rendered = packtool._jackson_dumps(
            {"elements": {"add": [{"id": "a"}, {"id": "b"}]}}
        )
        assert rendered == (
            "{\n"
            '  "elements" : {\n'
            '    "add" : [ {\n'
            '      "id" : "a"\n'
            "    }, {\n"
            '      "id" : "b"\n'
            "    } ]\n"
            "  }\n"
            "}"
        )


class TestBuild:
    def test_zips_paths_relative_to_the_content_root(self, tmp_path):
        root = tmp_path / "content" / "Windows_Execution_Chain.Folder.abc"
        root.mkdir(parents=True)
        (root / "F.Feed.u1.node").write_text(
            "name=F\npath=/Windows Execution Chain/F\ntype=Feed\nuuid=u1\n"
        )
        _write_meta(root / "F.Feed.u1.meta",
                    {"type": "Feed", "uuid": "u1", "version": "v1"})
        out = tmp_path / "pack.zip"

        packtool.build_zip(tmp_path / "content", out)

        with zipfile.ZipFile(out) as archive:
            names = sorted(archive.namelist())
        assert names == [
            "Windows_Execution_Chain.Folder.abc/F.Feed.u1.meta",
            "Windows_Execution_Chain.Folder.abc/F.Feed.u1.node",
        ]

    def test_refuses_to_build_a_tree_that_does_not_verify(self, tmp_path):
        root = tmp_path / "content" / "Windows_Execution_Chain.Folder.abc"
        root.mkdir(parents=True)
        (root / "F.Feed.u1.node").write_text(
            "name=F\npath=/Windows Execution Chain/F\ntype=Feed\nuuid=u1\n"
        )
        with pytest.raises(packtool.PackError):
            packtool.build_zip(tmp_path / "content", tmp_path / "pack.zip")
