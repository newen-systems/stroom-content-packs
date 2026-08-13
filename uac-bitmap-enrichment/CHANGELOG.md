# Changelog — uac-bitmap-enrichment

## 1.0.1 — 2026-08-13

### Changed

- Committed form is now **Stroom's canonical 7.13 export form** (complete Feed
  `.meta`, Jackson JSON rendering, trailing newlines) so a clean import followed
  by a GitRepo push produces zero no-op diffs. `packtool.py` gained `fmt`;
  `verify` now enforces canonical form. `volumeGroup` is baked into the Feed
  `.meta` and assumes `Default Volume Group` on the target instance.

## 1.0.0 — 2026-08-12

Initial release: `UAC_BITMAP` reference map (bit position → flag name, per the
Microsoft UserAccountControl table), tab-delimited source data, and the loader
chain (`UAC-BITMAP-REFERENCE` feed → `UAC-BITMAP-SPLITTER` → 
`UAC-BITMAP-REFERENCE-XSLT` → reference data store).
