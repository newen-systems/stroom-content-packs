# Stroom Content Packs

Importable content packs for [Stroom](https://github.com/gchq/stroom), the GCHQ
data processing platform. Each pack is a self-contained directory in Stroom's
native import format: verify it, zip it, import it.

| Pack | What it does |
|---|---|
| [`windows-execution-chain`](windows-execution-chain/) | Attributes Windows PowerShell activity to what launched it — 4688 process creation builds a process-ancestry state store, 4104 script blocks are resolved against it and classified with an `ExecutionContext` |
| [`uac-bitmap-enrichment`](uac-bitmap-enrichment/) | Decodes Active Directory `UserAccountControl` values in identity logs into flag names (`66050` → `ACCOUNTDISABLE NORMAL_ACCOUNT DONT_EXPIRE_PASSWORD`) via `stroom:bitmap-lookup()` |

## Using a pack

Every pack ships the same tooling. From the pack directory:

```bash
python3 packtool.py verify content                      # check the tree is importable
python3 packtool.py build  content dist/<pack>.zip      # build the import zip
python3 -m pytest tests/                                # run the pack's own guarantees
```

Import the zip through the Stroom UI (*Content → Import*) or the import API.
Each pack's README covers its documents, the feeds it expects, and any data it
needs uploaded.

## Design rules these packs follow

- **Frozen identity.** `pack.yml` lists every document's `(type, uuid)`. Stroom
  import matches on that pair, never on name — a regenerated uuid doesn't
  upgrade a document, it creates a silent duplicate. The uuids never change for
  the life of a pack.
- **Committed verbatim.** A Stroom content export is byte-stable; the tooling
  never reformats it, because every "tidy-up" is a diff the importer reports as
  a change on the next import.
- **Self-contained.** `packtool.py` is standard-library-only and copied into
  each pack, so a pack keeps working when the directory is copied elsewhere.
- **Machine-validated.** Each pack's `tests/` executes the shipped artefacts
  against the shipped data (regexes against the real file, uuid cross-checks,
  schema pins) rather than eyeballing them.

## Requirements

Stroom 7.12+ (see each pack's README for specifics). Python 3.10+ for the
tooling; `pytest` only for running the test suites.
