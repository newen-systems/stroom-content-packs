# Changelog — uac-bitmap-enrichment

## 1.0.0 — 2026-08-12

Initial release: `UAC_BITMAP` reference map (bit position → flag name, per the
Microsoft UserAccountControl table), tab-delimited source data, and the loader
chain (`UAC-BITMAP-REFERENCE` feed → `UAC-BITMAP-SPLITTER` → 
`UAC-BITMAP-REFERENCE-XSLT` → reference data store).
