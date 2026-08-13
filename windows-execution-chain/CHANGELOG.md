# Changelog

All notable changes to the Windows Execution Chain content pack.

The document UUIDs and pipeline element `id`s in [`pack.yml`](pack.yml) are the pack's
contract. They are frozen for the life of the pack: import matches on `(type, uuid)` and
never on name, so a regenerated UUID creates a duplicate document rather than upgrading
the original, and a renamed pipeline element id is silently dropped by any inheriting
pipeline. Any release that would change one is a new pack, not a new version.

## 1.1.0 — 2026-08-13

### Changed

- Committed form is now **Stroom's canonical 7.13 export form** — complete Feed
  `.meta` (defaults materialised, Stroom field order), Jackson JSON rendering,
  trailing newline on every file — so a clean import followed by a GitRepo push
  produces zero no-op diffs. `packtool.py` gained a `fmt` subcommand that
  rewrites a tree into this form, and `verify` now fails on non-canonical files.
  (Byte-equality proven against a live 7.13 GitRepo push.) Note: the canonical
  Feed form bakes in `volumeGroup` — instance-specific; assumes
  `Default Volume Group` on the target.
- `WINDOWS-SECURITY-EVENTS-PIPELINE` and `WINDOWS-POWERSHELL-EVENTS-PIPELINE`
  gained `RecordCountFilter` elements (`recordCountRead` after the splitter,
  `recordCountWritten` after the record output filter) so processed record
  counts flow into Stroom's processor metrics (records read/written per task,
  now exported via `/stroomAdmin/prometheusMetrics`).

## 1.0.0 — 2026-08-12

First release. Extracted from the deployment automation that had previously carried
this content as inventory declarations plus role-side XSLT files.

### Added

- `WINDOWS-SECURITY-EVENTS` feed and translation — 4688 process creation into the house
  `Data/@Name` taxonomy.
- `WINDOWS-PROCTREE-STATE-PIPELINE` — a `state_loader` writing `plan-b:2` into the
  `proctree` `TEMPORAL_STATE` store. Must process before the PowerShell pipeline, which is
  why it carries the higher processor-filter priority.
- `proctree` Plan B `TEMPORAL_STATE` store — 7-day retention, temporal because Windows
  reuses PIDs and parent attribution keyed on PID alone is wrong.
- `WINDOWS-POWERSHELL-EVENTS` feed and translation — 4104 script blocks resolved against
  the ancestry store via `stroom:lookup`, emitting `ExecutionContext`,
  `ExecutionInitiator` and `ExecutionMechanism`, with depth and cycle guards on the
  ancestry walk.
- The frozen field taxonomy, [`docs/TAXONOMY.md`](docs/TAXONOMY.md).
- `packtool.py` — `verify` and `build`, standard library only.

### Known limitations

- **Proven against synthetic 4688/4104 records only.** No Windows producer exists in the
  originating estate, so which `winevtlog` keys actually arrive is upstream documentation
  rather than observation.
- **Ingest only.** No index, Elasticsearch cluster, search or extraction pipeline ships;
  attach your own. See the README.
- **No processor filters.** Stroom refuses to update an active filter on re-import, so
  they cannot be upgraded by a pack. Create them yourself against the pack's pipelines.
- **4103 (module logging) is not translated yet** — only 4104.
