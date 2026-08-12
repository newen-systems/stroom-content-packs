"""Unit tests for the content-pack tool.

The tool is the only thing standing between a live Stroom export and a
committed, reviewable pack. Two behaviours are pinned here because getting them
wrong is silent: a ``.node`` still pointing at the folder it was exported from
(which plants that folder in a consumer's explorer), and a ``.meta`` stripped of
its ``version`` token — which does not remove churn but creates it, since Stroom
then reports every document as changed on every import.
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


class TestVerify:
    def _good(self, tmp_path):
        root = tmp_path / "Windows_Execution_Chain.Folder.abc"
        root.mkdir()
        (root / "F.Feed.u1.node").write_text(
            "name=F\npath=/Windows Execution Chain/F\ntype=Feed\nuuid=u1\n"
        )
        (root / "F.Feed.u1.meta").write_text(
            json.dumps({"type": "Feed", "uuid": "u1", "name": "F", "version": "v1"}) + "\n"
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
        meta.write_text(json.dumps({"type": "Feed", "uuid": "u1", "name": "F"}) + "\n")
        assert any("version" in p for p in packtool.verify_tree(content))

    def test_a_uuid_disagreeing_with_the_filename_is_a_problem(self, tmp_path):
        content = self._good(tmp_path)
        meta = next(content.rglob("*.meta"))
        meta.write_text(
            json.dumps({"type": "Feed", "uuid": "WRONG", "name": "F", "version": "v1"}) + "\n")
        assert any("uuid" in p for p in packtool.verify_tree(content))

    def test_a_stale_folder_path_is_a_problem(self, tmp_path):
        content = self._good(tmp_path)
        node = next(content.rglob("*.node"))
        node.write_text("name=F\npath=/Example/Windows Hosts/F\ntype=Feed\nuuid=u1\n")
        assert any("path" in p for p in packtool.verify_tree(content))


class TestBuild:
    def test_zips_paths_relative_to_the_content_root(self, tmp_path):
        root = tmp_path / "content" / "Windows_Execution_Chain.Folder.abc"
        root.mkdir(parents=True)
        (root / "F.Feed.u1.node").write_text(
            "name=F\npath=/Windows Execution Chain/F\ntype=Feed\nuuid=u1\n"
        )
        (root / "F.Feed.u1.meta").write_text(
            json.dumps({"type": "Feed", "uuid": "u1", "version": "v1"}) + "\n")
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
