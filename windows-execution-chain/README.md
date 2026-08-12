# Windows Execution Chain — a Stroom content pack

Attribution for Windows process execution. Windows tells you *that* PowerShell ran a
script block; it does not tell you *what launched it*. This pack reconstructs the chain:
it loads 4688 process-creation events into a Plan B `TEMPORAL_STATE` ancestry store, then
resolves every 4104 script block against that store to classify how the code was
initiated.

Each event comes out as `event-logging:3` with the execution context attached:

| `Data/@Name` | Meaning |
|---|---|
| `ExecutionContext` | How the script was initiated, from the resolved ancestry |
| `ExecutionInitiator` | The parent process command |
| `ExecutionMechanism` | The mechanism class of the initiation |
| `ParentProcessId` / `ParentCommand` | The resolved parent |
| `ScriptBlockId`, `ScriptBlockText`, `MessageNumber`, `MessageTotal` | The 4104 payload |

The full frozen field taxonomy is [`docs/TAXONOMY.md`](docs/TAXONOMY.md).

**Requires Stroom 7.12 or later** — the Plan B state store is a 7.12 feature.

---

## Install

### By hand

```bash
python3 packtool.py build content dist/windows-execution-chain-1.0.0.zip
```

Then in Stroom: **Explorer → right-click → Import**, and select the ZIP.

Or over the API — upload, then import:

```bash
# curl -K keeps the token out of the process list
printf 'header = "Authorization: Bearer %s"\n' "$STROOM_API_KEY" > .curlrc && chmod 600 .curlrc

KEY=$(curl -sS -K .curlrc -F fileUpload=@dist/windows-execution-chain-1.0.0.zip \
      https://<stroom>/importfile.rpc | sed 's/.*key=\([a-f0-9-]*\).*/\1/')

curl -sS -K .curlrc -H 'Content-Type: application/json' -X POST \
  https://<stroom>/api/content/v1/import \
  -d "{\"resourceKey\":{\"key\":\"$KEY\",\"name\":\"pack.zip\"},
       \"importSettings\":{\"importMode\":\"CREATE_CONFIRMATION\"},\"confirmList\":[]}"
```

`CREATE_CONFIRMATION` is a **dry run** — it reports per-document `NEW`/`UPDATE`/`EQUAL`
and writes nothing. Swap it for `ACTION_CONFIRMATION`, passing back the `confirmList` you
just received, to apply.

> Do not use `ansible.builtin.uri` with `body_format: form-multipart` for the upload. It
> base64-encodes file parts and sets `Content-Transfer-Encoding: base64`, which
> `multipart/form-data` servlets do not decode. Stroom stores the base64 text and the
> import fails with `Error creating ZipFile object … Error reading Zip content`.

### With deployment automation

Point your automation at the pack directory, build the zip with `packtool.py`,
and drive the same two-step import API shown above — `CREATE_CONFIRMATION` as
the dry run, `ACTION_CONFIRMATION` to apply.

---

## What a shipper must send

The pack normalises two feeds. A consumer's log shipper has to deliver these feed names
with JSON-shaped Windows Event Log records:

| Feed | Channel | Key event IDs |
|---|---|---|
| `WINDOWS-SECURITY-EVENTS` | `Security` | **4688** (process creation) |
| `WINDOWS-POWERSHELL-EVENTS` | `Microsoft-Windows-PowerShell/Operational` | **4104** (script block) |

### Collection policy — the pack is inert without this

These are producer-side settings. Get them wrong and the pipelines run against nothing:

- **4688 needs two separate things enabled.** *Audit Process Creation* under Detailed
  Tracking gives you the event; the **"Include command line in process creation events"**
  policy is a **separate template and off by default**. Without it there is no
  `ParentCommand` to resolve and the ancestry gate is blind.
- **Command lines can carry secrets.** Anything passed as an argument — passwords, tokens
  — lands in the event. Redact at the Stroom pipeline before any onward index leg.
- **4688 parent attribution needs Windows 10 / Server 2016 or later** ("Creator Process
  Name"). Correlate the parent by **PID *and* a time window**, never PID alone — Windows
  reuses PIDs, and this pack's store is temporal for exactly that reason.
- **Scheduled-task ancestry is `svchost.exe`** (the Schedule service), **not
  `taskeng.exe`**, which has been dead since Windows 10 1511. Detection logic keyed on
  `taskeng.exe` matches nothing on any supported OS.
- **Sysmon Event 1 is the better source** where you have it: parent command line, hashes
  and signer arrive in one event with no correlation needed. This pack targets 4688
  because it is universally available.

---

## Ingest only — by design

The pack ends at normalised `event-logging:3` streams. It ships **no index, no
Elasticsearch cluster, no search or extraction pipeline**, so it is not searchable out of
the box; you attach your own index/search leg to the feeds. That seam is deliberate — an
index schema belongs to whoever runs the cluster.

It also ships no **processor filters**. Stroom refuses to update an existing active filter
on re-import, so filters cannot be upgraded by a pack and would strand you on whatever
first shipped. Create them against the pack's pipelines yourself.

---

## Inherit from this pack — do not edit it

**A re-import overwrites local edits with no warning.** In the auto-confirm mode used by
automated installs, only `name`, `createTime` and `createUser` survive; XSLT bodies and
pipeline structure are replaced wholesale. Anything you change in place is silently lost
on the next version bump.

The supported way to adapt it is **Content Templates → `INHERIT_PIPELINE`** with **Copy
Pipeline Element Dependencies**, which copies the XSLT into your own folder and re-points
the inheriting pipeline at your copy, so your changes and pack upgrades stop fighting.

### The contract

Two things are frozen for the life of the pack, and both are load-bearing:

- **Document UUIDs** (listed in [`pack.yml`](pack.yml)). Import matches on
  `(type, uuid)` and **never on name**. A regenerated UUID does not upgrade the document —
  it creates a second one beside it with the same name.
- **Pipeline element `id`s.** Inheritance joins elements by string id. Rename one and the
  inheriting reference is **silently dropped**: the element runs unconfigured and produces
  wrong or empty output instead of failing.

### Do not reformat `content/`

It is a verbatim Stroom export and must stay that way. Measured on 7.12.6, an export is
byte-stable between runs, so tidying it only creates diffs the importer treats as changes:

- Strip the `version` token from a `.meta` and Stroom reports
  `updatedFieldList: ["version"]` for **every** document, rewriting the whole pack on
  every import.
- Add the trailing newline the export omits and every XSLT reports `["data"]`.

`packtool.py verify content` enforces this, and `build` refuses to package a tree that
fails it.

---

## Layout

```
pack.yml        identity, version, min Stroom version, the frozen document contract
packtool.py     verify / build (standard library only)
tests/          pytest for the tool
content/        the payload — a verbatim Stroom export, imported as-is
docs/TAXONOMY.md  the frozen Data/@Name field taxonomy
```
