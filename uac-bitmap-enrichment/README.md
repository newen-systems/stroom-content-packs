# UAC Bitmap Enrichment — a Stroom content pack

Decodes Active Directory `UserAccountControl` values in identity logs into their
flag names using `stroom:bitmap-lookup()`. A raw value like `66050` becomes
`ACCOUNTDISABLE NORMAL_ACCOUNT DONT_EXPIRE_PASSWORD`.

Ships the whole loader chain plus the data:

| Document | Type | Role |
|---|---|---|
| `UAC-BITMAP-REFERENCE` | Feed | Reference feed the TSV is uploaded to |
| `UAC-BITMAP-SPLITTER` | TextConverter | Tab-delimited TSV → `records:2` |
| `UAC-BITMAP-REFERENCE-XSLT` | XSLT | `records:2` → `reference-data:2`, map `UAC_BITMAP` |
| `UAC-BITMAP-REFERENCE-PIPELINE` | Pipeline | dsParser → xsltFilter → referenceDataFilter |
| `data/uac-bitmap.tsv` | data (not a document) | The bit-position → flag table |

Flag table source:
[Microsoft — UserAccountControl flags](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties).

**Requires Stroom 7.12 or later.** Note: releases without the fix for
[gchq/stroom#5713](https://github.com/gchq/stroom/issues/5713) return the matched
flags concatenated (`ACCOUNTDISABLENORMAL_ACCOUNT`) instead of space delimited —
the lookups still work, but don't parse the un-spaced form.

## The contract: keys are bit POSITIONS, not flag values

`bitmap-lookup` decomposes the composite value itself: `66050` → binary
`1 0000 0010 0000 0010` → set bits `1, 9, 16` → one map lookup per **position**.
The map therefore keys on `0, 1, 3, 4, …, 26` — never on `1, 2, 8, 512, …`.
A map keyed by flag *values* misses almost every lookup.

Gaps are fine. Bits with no defined UAC flag (2, 10, 14, 15, 25) are simply
absent from the table: an undefined bit is never set in real data, so it is
never queried. If one ever *is* set, the lookup logs a `key not found` warning
naming the exact bit — a useful anomaly signal, which is why the gaps are not
padded with spacer entries. The TSV's third column (`hexValue`) is documentation
only; the splitter ignores it.

## Install

```bash
python3 packtool.py verify content
python3 packtool.py build  content dist/uac-bitmap-enrichment-1.0.0.zip
```

Import the zip via *Content → Import*, or drive Stroom's two-step import API
from your deployment automation (`CREATE_CONFIRMATION` dry run, then
`ACTION_CONFIRMATION` to apply — see the windows-execution-chain README).

## Load the reference data

Upload `data/uac-bitmap.tsv` to the `UAC-BITMAP-REFERENCE` feed (UI *Data →
Upload*, stream type **Raw Reference**), then run `UAC-BITMAP-REFERENCE-PIPELINE`
over it with a processor filter on that feed. Re-upload whenever the table
changes; reference lookups are effective-time aware.

## Use in an event translation

Attach `UAC-BITMAP-REFERENCE-PIPELINE` as a pipeline reference on the event
pipeline's XSLTFilter, then:

```xml
<UACFlags>
  <xsl:value-of select="stroom:bitmap-lookup('UAC_BITMAP', data[@name='UserAccountControl']/@value)"/>
</UACFlags>
```

Decimal and `0x`-hex inputs both work:

| `UserAccountControl` | `<UACFlags>` |
|---|---|
| `512` | `NORMAL_ACCOUNT` |
| `514` | `ACCOUNTDISABLE NORMAL_ACCOUNT` |
| `66048` | `NORMAL_ACCOUNT DONT_EXPIRE_PASSWORD` |
| `66050` | `ACCOUNTDISABLE NORMAL_ACCOUNT DONT_EXPIRE_PASSWORD` |
| `4096` | `WORKSTATION_TRUST_ACCOUNT` |
| `532480` | `SERVER_TRUST_ACCOUNT TRUSTED_FOR_DELEGATION` |
| `0x202` | `ACCOUNTDISABLE NORMAL_ACCOUNT` |
