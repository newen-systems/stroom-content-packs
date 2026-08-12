#!/usr/bin/env python3
"""Verify and build a Stroom content pack.

A Stroom content export is committable verbatim. Do not reformat it — measured
on 7.12.6, an export is byte-stable between runs, and every "tidy-up" is a diff
the importer reports as a change:

* Stripping the ``version`` token from a ``.meta`` does not remove noise, it
  *creates* it. Stroom compares the incoming version against the stored one and
  reports ``updatedFieldList: ["version"]`` for every document, so a stripped
  pack rewrites all of its content on every single import.
* Appending the trailing newline that exports omit rewrites the document body,
  and Stroom reports ``["data"]`` on every XSLT.

So this tool does not normalise anything. It checks the tree is importable and
zips it. ``verify`` catches the two failures that actually break a shared pack:
a ``.node`` whose ``path=`` still names the folder the document was exported
from (which would plant that folder in a consumer's explorer), and a ``.meta``
whose uuid disagrees with its filename (which silently creates a duplicate,
because import matches on ``(type, uuid)`` and never on name).

Usage::

    packtool.py verify <content_dir>
    packtool.py build  <content_dir> <out_zip>

Standard library only, so the pack stays self-contained when copied elsewhere.
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path
from typing import Iterator

# Document bodies, by document type. A `.node` and a `.meta` accompany every
# document; these are the type-specific payloads that sit alongside them.
BODY_SUFFIXES = (".xsl", ".json", ".xml", ".txt")

# Stroom's optimistic-lock token. Stable between exports; it changes only when
# the document is actually written, so it belongs in the committed pack.
VERSION_KEY = "version"


class PackError(Exception):
    """A pack is malformed in a way that must not reach a consumer."""


def _node_fields(node_text: str) -> dict[str, str]:
    """Parse a ``.node`` file's ``key=value`` lines."""
    fields: dict[str, str] = {}
    for line in node_text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip()
    return fields


def _folder_segment_to_name(segment: str) -> str:
    """``Windows_Execution_Chain.Folder.abc`` -> ``Windows Execution Chain``."""
    return segment.rsplit(".", 2)[0].replace("_", " ")


def node_path_matches(node_text: str, rel_dir: str) -> bool:
    """Does the node's ``path=`` agree with the directory chain holding it?

    ``rel_dir`` is the document's directory relative to the content root, e.g.
    ``Windows_Execution_Chain.Folder.abc``. Stroom writes filenames with spaces
    replaced by underscores, so the comparison folds them back.

    A node with no ``path=`` never matches — that is a malformed export, not a
    document at the root.
    """
    path = _node_fields(node_text).get("path")
    if path is None:
        return False

    expected = [_folder_segment_to_name(s) for s in Path(rel_dir).parts if s]
    actual = [s for s in path.split("/") if s]

    # A folder document's own path ends at the folder; every other document
    # appends its own name. Compare only the folder chain either way.
    if len(actual) == len(expected):
        return actual == expected
    return actual[:-1] == expected


def _sibling(path: Path, suffix: str) -> Path:
    """Companion file of ``path`` with a different final suffix.

    Not ``Path.with_suffix``: a document filename is ``<name>.<Type>.<uuid>.<ext>``
    and ``with_suffix`` would treat ``.<uuid>`` as the suffix to replace,
    silently producing ``F.Feed.meta`` from ``F.Feed.u1.node``.
    """
    base = path.name[: -len(path.suffix)] if path.suffix else path.name
    return path.parent / (base + suffix)


def iter_docs(content_dir: Path) -> Iterator[Path]:
    """Yield every ``.node`` file in the tree — one per document."""
    yield from sorted(content_dir.rglob("*.node"))


def _verify_one(node: Path, content_dir: Path) -> list[str]:
    """Problems with the single document described by ``node``."""
    problems: list[str] = []
    rel = node.relative_to(content_dir)
    rel_dir = str(rel.parent) if str(rel.parent) != "." else ""

    if not node_path_matches(node.read_text(encoding="utf-8"), rel_dir):
        problems.append(
            f"{rel}: node path= disagrees with its directory — the document still "
            f"points at the folder it was exported from"
        )

    # Stroom exports a Folder as a bare .node with no .meta — a folder has no
    # settings to carry. Every pack ships its own root folder, so demanding a
    # .meta here would reject every well-formed pack.
    if _node_fields(node.read_text(encoding="utf-8")).get("type") == "Folder":
        return problems

    meta = _sibling(node, ".meta")
    if not meta.exists():
        problems.append(f"{rel}: no matching .meta")
        return problems

    try:
        parsed = json.loads(meta.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        problems.append(f"{meta.relative_to(content_dir)}: invalid JSON: {exc}")
        return problems

    if VERSION_KEY not in parsed:
        problems.append(
            f"{meta.relative_to(content_dir)}: has no version token. Commit the "
            f"export verbatim — Stroom compares the incoming version and reports "
            f"every document as changed when it is missing"
        )

    # Filename is <name>.<Type>.<uuid>.meta; the uuid inside must agree, because
    # import matches on (type, uuid) and a mismatch creates a silent duplicate.
    filename_uuid = node.name[: -len(node.suffix)].rsplit(".", 1)[-1]
    if parsed.get("uuid") != filename_uuid:
        problems.append(
            f"{meta.relative_to(content_dir)}: uuid {parsed.get('uuid')!r} does not "
            f"match the filename's {filename_uuid!r}"
        )

    return problems


def verify_tree(content_dir: Path) -> list[str]:
    """Return every problem found in the tree; empty means the pack is clean."""
    if not content_dir.is_dir():
        raise PackError(f"{content_dir} is not a directory")

    problems: list[str] = []
    for node in iter_docs(content_dir):
        problems.extend(_verify_one(node, content_dir))

    orphans = [
        body.relative_to(content_dir)
        for suffix in BODY_SUFFIXES
        for body in sorted(content_dir.rglob(f"*{suffix}"))
        if not _sibling(body, ".node").exists()
    ]
    problems.extend(f"{o}: body with no matching .node" for o in orphans)

    return problems


def build_zip(content_dir: Path, out_zip: Path) -> None:
    """Zip the tree, refusing to package anything that does not verify."""
    problems = verify_tree(content_dir)
    if problems:
        raise PackError(
            "refusing to build a pack that does not verify:\n  "
            + "\n  ".join(problems)
        )

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in content_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, path.relative_to(content_dir).as_posix())


def _cmd_verify(args: argparse.Namespace) -> int:
    problems = verify_tree(args.content_dir)
    if problems:
        for problem in problems:
            print(f"PROBLEM: {problem}", file=sys.stderr)
        return 1
    print(f"OK: {len(list(iter_docs(args.content_dir)))} documents, 0 problems")
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    build_zip(args.content_dir, args.out_zip)
    print(f"built {args.out_zip} ({args.out_zip.stat().st_size} bytes)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    for name, handler, helptext in (
        ("verify", _cmd_verify, "check the tree is committable and importable"),
        ("build", _cmd_build, "verify, then zip for import"),
    ):
        cmd = sub.add_parser(name, help=helptext)
        cmd.add_argument("content_dir", type=Path)
        if name == "build":
            cmd.add_argument("out_zip", type=Path)
        cmd.set_defaults(handler=handler)

    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except PackError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
