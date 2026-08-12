---
title: "Windows audit pack — frozen house taxonomy & pack contract"
type: reference
status: active
updated: 2026-08-11
---

# Windows audit pack — frozen contract (Milestone 1)

This file is the public contract every later Windows-audit milestone depends
on. **Do not invent a `Data/@Name` outside this list.** Renaming a pipeline
element `id` or regenerating a pack UUID is a breaking change (Stroom joins
inheritance by element id; import matches on `(type, UUID)`).

Source of truth for intent:
`docs/designs/2026-08-11-stroom-windows-audit-content-pack.md` §2 / §4 / §5.
This file freezes the *names* the estate content actually emits.

---

## 1. House `Data/@Name` taxonomy

Capitalised `Name` / `Value` attributes on `event-logging:3` `<Data>` elements.
Schema v4.1.0 (namespace `event-logging:3`) has no native parent-process or
script-block modelling, so these bags are the sanctioned extension point
(same pattern as community Linux audit packs using `ppid`).

| `Data/@Name` | Source | Purpose |
|---|---|---|
| `ParentProcessId` | 4688 Creator Process ID / Sysmon ParentProcessId | Parent PID (decimal string preferred; hex accepted at translation) |
| `ParentCommand` | 4688 Creator Process Name / Sysmon ParentImage basename | Parent executable name (e.g. `gpscript.exe`) |
| `ProcessStartTime` | 4688 event time (or explicit NewProcess start if present) | ISO-8601 `yyyy-MM-ddTHH:mm:ss.SSSZ` — disambiguates PID reuse |
| `LogonId` | 4688 SubjectLogonId / 4624 TargetLogonId | Windows LUID join key (hex `0x…`) |
| `ScriptBlockText` | 4104 ScriptBlockText | PowerShell script body (may be partial when MessageNumber/Total split) |
| `ScriptBlockId` | 4104 ScriptBlockId | Correlates split 4104 fragments |
| `MessageNumber` | 4104 MessageNumber | 1-based fragment index |
| `MessageTotal` | 4104 MessageTotal | Fragment count |
| `ExecutionContext` | classified at translation | See §2 enum |
| `ExecutionInitiator` | classified at translation | Human-readable initiator (`gpscript.exe`, task path, …) |
| `ExecutionMechanism` | classified at translation | Coarse mechanism label (`group_policy`, `scheduled_task`, …) matching context where known |

### Already-emitted Windows names (kept; do not rename)

These pre-date this pack and stay stable for index continuity:

`WindowsEventId`, `Channel`, `Provider`, `RecordNumber`, `UserName`, `UserId`,
`InitiatorUser`, `LogonType`, `SessionId`, `ProcessId`, `pid`, `SrcIp`,
`Tenant`, `Zone`, `OperatingSystem`, `SourceType`, `SourcePath`, `HostIP`,
`Feed`.

`LogonId` (this pack) is the **canonical** Windows LUID name going forward.
`SessionId` continues to carry the same LUID for the 4624 family so existing
dashboards keep working; 4688 emits **both** `LogonId` and `SessionId` with
the same value.

### Planned / Milestone 2 (named now, not emitted yet)

`GpoName`, `TaskName`, `WmiConsumer`, secret-redaction markers. Secret
redaction itself is Milestone 2 (design §6) — note only.

---

## 2. `ExecutionContext` enum

Emitted as `Data Name="ExecutionContext"`. **`unknown` is explicit** — never
silently drop attribution.

| Value | Classification rule (parent process image basename, case-insensitive) |
|---|---|
| `interactive_user` | parent is `explorer.exe` or `userinit.exe` |
| `group_policy` | parent is `gpscript.exe` (or GroupPolicy feed evidence, M2) |
| `scheduled_task` | parent is `svchost.exe` with Schedule service ancestry, or `taskeng.exe` (legacy); TaskScheduler feed, M2 |
| `remote_winrm` | parent is `wsmprovhost.exe` (or WinRM feed, M2) |
| `wmi` | parent is `WmiPrvSE.exe` (or WMI feed, M2) |
| `service` | parent is `services.exe` |
| `unknown` | parent missing from Plan B store, unrecognised parent, or lookup failed |

Companion bags:

- `ExecutionInitiator` — parent command / GPO / task name when known; else the
  parent image basename; else empty (omit the Data element).
- `ExecutionMechanism` — same string as `ExecutionContext` for M1 (feeds may
  refine later).

---

## 3. Process ancestry store (Plan B)

| Item | Value |
|---|---|
| PlanBDoc name / map | `proctree` (lowercase — PlanBFilter lowercases map names) |
| StateType | `TEMPORAL_STATE` |
| Key | `host\|pid` (PID decimal; host is Fluent Bit `host` / Computer) |
| Temporal time | process start / 4688 event time |
| Value | `ParentCommand\|ParentProcessId` (pipe-delimited plain string) |
| Key size | must stay &lt; 507 bytes |

**Why not `host|pid|processStartTime` as the key?** TEMPORAL_STATE already
disambiguates PID reuse via the time axis. Putting start time in the key would
prevent a 4104 (which only knows its own PID + event time) from finding its
4688 parent. The design's "start time included" requirement is met by the
temporal dimension + `ProcessStartTime` on the event.

**Nested `/` lookups (`proctree/proctree/proctree`):** Stroom nested lookup
uses the *value* of hop N as the *key* of hop N+1. With value =
`ParentCommand|ParentProcessId` nested map paths do not walk ancestry. M1
walks hops with sequential `stroom:lookup('proctree', host\|parentPid, time)`
in XSLT (depth guard + PID-reuse cycle guard). Nested map paths remain a
future option if value is changed to pure `host|pid`.

### Plan B risks (accepted, documented)

- Undocumented on stroom-docs; `// TODO TEMPORARY INTEGRATION` on
  `stroom:lookup()` path that treats a pipelineReference's `pipeline` DocRef
  as a PlanB doc when `type == PlanB` (7.12.6 `ReferenceData.java`).
- Merge job ~1 min — **4688/state_loader must run before 4104** (processor
  filter priority).
- Active upstream bug-fix stream (LMDB segfault/snapshot races).
- If Plan B is unusable on this stack: **stop and report** — do not fall back
  to reference data (latest-effective-stream defect). Decision is for
  fable/operator.

---

## 4. Frozen pack UUIDs (pack packaging contract)

These UUIDs are the **pack** contract (Content Store / git-backed export).
The estate Ansible path matches on `(name, folder)` and may retain
server-minted UUIDs for documents that already exist. New pack releases must
**not** regenerate these.

| Document | Type | UUID |
|---|---|---|
| `proctree` | PlanB | `434f29d5-8b85-54de-a351-0bdb3ec88642` |
| `WINDOWS-SECURITY-EVENTS` | Feed | `5b56a438-3d9b-5ef5-a9d9-7dbcdcd85106` |
| `WINDOWS-POWERSHELL-EVENTS` | Feed | `b8cd7557-d198-513d-ada3-5b38548ce03b` |
| `WINDOWS-SECURITY-EVENTS-PIPELINE` | Pipeline | `6d343393-649a-5ea3-9594-4498f7d15da1` |
| `WINDOWS-POWERSHELL-EVENTS-PIPELINE` | Pipeline | `2e5a4318-1cda-554a-b77f-b845d6a776df` |
| `WINDOWS-PROCTREE-STATE-PIPELINE` | Pipeline | `35479b47-62c4-5e74-9b1d-07f0fbf17394` |
| `WINDOWS-SECURITY-EVENTS-XSLT` | XSLT | `9c2f4abe-5feb-54d6-b44f-62175daf74f9` |
| `WINDOWS-POWERSHELL-EVENTS-XSLT` | XSLT | `8525a1d5-21e0-597d-950b-cde834b470e6` |
| `WINDOWS-PROCTREE-STATE-XSLT` | XSLT | `5f4a446c-e790-5f93-abf9-b804792223b2` |

Generated once via UUID v5 (`url` namespace + `stroom-windows-audit/…` name).

---

## 5. Frozen pipeline element `id`s

These are public API for pipeline inheritance. Never rename across a release.

| Kind | Element id | Type |
|---|---|---|
| translation (json) | `jsonParser` | JSONParser |
| translation | `splitFilter` | SplitFilter |
| translation | `xsltFilter` | XSLTFilter |
| translation | `eventsSchemaFilter` | SchemaFilter |
| translation | `recordOutputFilter` | RecordOutputFilter |
| translation | `xmlWriter` | XMLWriter |
| translation | `streamAppender` | StreamAppender |
| state_loader (json) | `jsonParser` | JSONParser |
| state_loader | `splitFilter` | SplitFilter |
| state_loader | `xsltFilter` | XSLTFilter |
| state_loader | `planBFilter` | PlanBFilter |

---

## 6. Feed contract (M1 scope)

| Feed | Channel | Event IDs handled |
|---|---|---|
| `WINDOWS-SECURITY-EVENTS` | Security | 4624/4625/4634 family (existing) + **4688** (M1) |
| `WINDOWS-POWERSHELL-EVENTS` | Microsoft-Windows-PowerShell/Operational | **4104** (M1); 4103 later |

Folder: `Windows Execution Chain`. Stream type: Raw Events. Retention: 365d.
