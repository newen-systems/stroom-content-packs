#!/usr/bin/env python3
"""Verify, format and build a Stroom content pack.

A pack is committed in **Stroom's canonical export form**, so that the first
bidirectional GitRepo sync produces zero no-op diffs. The canonical form was
measured from a live Stroom 7.13 GitRepo push (commit ``a5d52b30`` on
``infra/stroom-content-packs``, 2026-08-13):

* Every text file ends with exactly one trailing newline.
* ``.meta`` JSON is rendered in Jackson ``DefaultPrettyPrinter`` style —
  2-space indent, ``"key" : value`` separators, one-line arrays.
* A ``Feed`` ``.meta`` carries the complete document model: fields the author
  omitted are materialised with their 7.13 defaults (``classification``,
  ``contextEncoding``, ``dataFormat``, ``contextFormat``, ``schema``,
  ``schemaVersion``, ``volumeGroup``) in Stroom's serialisation order.

(Earlier revisions of this tool refused to normalise, measured against 7.12.6
zip exports which omitted trailing newlines and the default fields. The 7.13
GitRepo exporter writes the complete form above, so the canonical target moved
with it. ``volumeGroup`` is instance-specific; the default assumes the target
instance keeps ``Default Volume Group``.)

``fmt`` rewrites a tree into canonical form; ``verify`` fails on any file that
is not canonical, plus the two failures that actually break a shared pack: a
``.node`` whose ``path=`` still names the folder the document was exported
from (which would plant that folder in a consumer's explorer), and a ``.meta``
whose uuid disagrees with its filename (which silently creates a duplicate,
because import matches on ``(type, uuid)`` and never on name). The ``version``
token stays committed verbatim — stripping it makes Stroom report
``updatedFieldList: ["version"]`` for every document on every import.

Usage::

    packtool.py verify <content_dir>
    packtool.py fmt    <content_dir>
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

# Every file the canonical form applies to (trailing newline, and for .meta
# the canonical JSON rendering as well).
TEXT_SUFFIXES = (".node", ".meta") + BODY_SUFFIXES

# Stroom's optimistic-lock token. Stable between exports; it changes only when
# the document is actually written, so it belongs in the committed pack.
VERSION_KEY = "version"

# Stroom 7.13 Feed serialisation order, and the defaults it materialises for
# fields an author omits. Order and values measured from a live GitRepo push.
FEED_FIELD_ORDER = (
    "type", "uuid", "name", "version", "description", "classification",
    "encoding", "contextEncoding", "retentionDayAge", "reference",
    "streamType", "dataFormat", "contextFormat", "schema", "schemaVersion",
    "status", "volumeGroup",
)
FEED_DEFAULTS = {
    "classification": "",
    "contextEncoding": "UTF-8",
    "dataFormat": "",
    "contextFormat": "",
    "schema": "",
    "schemaVersion": "",
    "volumeGroup": "Default Volume Group",
}


class PackError(Exception):
    """A pack is malformed in a way that must not reach a consumer."""


def _jackson_dumps(value, depth: int = 0) -> str:
    """Render ``value`` the way Jackson's ``DefaultPrettyPrinter`` does.

    Objects indent two spaces per level with ``"key" : value`` separators;
    arrays render on one line with padded brackets; empty containers render
    as ``{ }`` / ``[ ]``. This is what Stroom's exporter
    (``SerializationFeature.INDENT_OUTPUT``) emits, so matching it exactly is
    what keeps a Stroom push byte-identical to the committed pack.
    """
    pad = "  " * depth
    inner = "  " * (depth + 1)
    if isinstance(value, dict):
        if not value:
            return "{ }"
        entries = ",\n".join(
            f'{inner}{json.dumps(str(k), ensure_ascii=False)} : '
            f'{_jackson_dumps(v, depth + 1)}'
            for k, v in value.items()
        )
        return "{\n" + entries + "\n" + pad + "}"
    if isinstance(value, list):
        if not value:
            return "[ ]"
        # Jackson's DefaultPrettyPrinter does not indent array content: items
        # render at the array's own depth, so an object item's keys sit one
        # level in and `}, {` aligns with the array's parent key.
        items = ", ".join(_jackson_dumps(v, depth) for v in value)
        return "[ " + items + " ]"
    return json.dumps(value, ensure_ascii=False)


def canonical_meta(parsed: dict) -> dict:
    """The canonical (complete, ordered) form of a parsed ``.meta``.

    Only ``Feed`` documents gain fields: Stroom 7.13 materialises the
    defaults above and fixes the field order. Every other type keeps its
    fields untouched (their export form is already minimal); unknown Feed
    fields are preserved after the known ones in their original order.
    """
    if parsed.get("type") != "Feed":
        return dict(parsed)

    merged = {**FEED_DEFAULTS, **parsed}
    ordered = {k: merged[k] for k in FEED_FIELD_ORDER if k in merged}
    ordered.update(
        (k, v) for k, v in parsed.items() if k not in FEED_FIELD_ORDER
    )
    return ordered


def render_meta(parsed: dict) -> str:
    """Canonical file content for a ``.meta`` document, newline included."""
    return _jackson_dumps(canonical_meta(parsed)) + "\n"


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


def _iter_text_files(content_dir: Path) -> Iterator[Path]:
    """Every file in the tree the canonical form applies to."""
    for path in sorted(content_dir.rglob("*")):
        if path.is_file() and path.suffix in TEXT_SUFFIXES:
            yield path


def fmt_tree(content_dir: Path) -> list[str]:
    """Rewrite the tree into canonical form; return the files changed."""
    if not content_dir.is_dir():
        raise PackError(f"{content_dir} is not a directory")

    changed: list[str] = []
    for path in _iter_text_files(content_dir):
        original = path.read_text(encoding="utf-8")
        if path.suffix == ".meta":
            try:
                updated = render_meta(json.loads(original))
            except json.JSONDecodeError as exc:
                raise PackError(
                    f"{path.relative_to(content_dir)}: invalid JSON: {exc}"
                ) from exc
        else:
            updated = original.rstrip("\n") + "\n"
        if updated != original:
            path.write_text(updated, encoding="utf-8")
            changed.append(str(path.relative_to(content_dir)))
    return changed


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

    # Canonical-form checks: a non-canonical file is the seed of a no-op diff
    # on the pack's first bidirectional GitRepo sync.
    for path in _iter_text_files(content_dir):
        rel = path.relative_to(content_dir)
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".meta":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue  # already reported above
            if text != render_meta(parsed):
                problems.append(
                    f"{rel}: not in canonical Stroom export form — run "
                    f"`packtool.py fmt` (complete Feed fields, Jackson "
                    f"rendering, trailing newline)"
                )
        elif not text.endswith("\n") or text.endswith("\n\n"):
            problems.append(
                f"{rel}: must end with exactly one trailing newline — run "
                f"`packtool.py fmt`"
            )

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


def _cmd_fmt(args: argparse.Namespace) -> int:
    changed = fmt_tree(args.content_dir)
    for rel in changed:
        print(f"formatted {rel}")
    print(f"OK: {len(changed)} file(s) rewritten into canonical form")
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    build_zip(args.content_dir, args.out_zip)
    print(f"built {args.out_zip} ({args.out_zip.stat().st_size} bytes)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    for name, handler, helptext in (
        ("verify", _cmd_verify, "check the tree is canonical and importable"),
        ("fmt", _cmd_fmt, "rewrite the tree into canonical Stroom export form"),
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
