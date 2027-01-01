# UtoAegis: behavioral detection

[![CI](https://github.com/Utopias187/UtoAegis-Behavioral-Detection/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Utopias187/UtoAegis-Behavioral-Detection/actions/workflows/ci.yml)

Copyright © 2026 Francisco Jaimes. All rights reserved.

Windows endpoint security in C# and .NET 10. This repository is milestone 18 of
[UtoAegis](https://uto-aegis.vercel.app): it watches what each running program
does, scores it, and explains every point of the score.

## What it detects

It collects process, registry, file, network and image-load events from Windows
(ETW), groups them by program over a five-minute window, and looks for these
signals:

| Signal | Points |
| --- | ---: |
| Changes a registry location used to start programs automatically | 15 |
| Loads an image with an invalid signature | 15 |
| Changes many files quickly (at least 20) | 20 |
| Connects out to a public address | 8 |
| Startup registry change **and** a public connection | 25 more |
| Invalid image **and** a public connection | 25 more |
| Runs elevated **and** changes a startup registry location | 20 |

A weak signal earns part of its points, and each category has a cap. A score of
35 or more means `Review`, and 85 or more means `Malicious`.

## Sample results

These come from the
[calibration data](tests/UtoAegis.Core.Tests/Fixtures/Behavior/behavior-calibration-corpus.json),
and a test fails if any of them changes:

| What the program did | Score | Verdict |
| --- | ---: | --- |
| Changed 10 files, made one public connection | 8 | `NoKnownThreat` |
| One startup registry change | 8 | `NoKnownThreat` |
| Startup registry change, then a public connection | 38 | `Review` |
| All of the signals above | 100 | `Malicious` |
| The same, but some events were lost | 100 | `Review`, confidence 70% |
| Nothing seen, and the event source was unreliable | 0 | `Inconclusive` |

The last two rows matter most: lost events lower confidence, and silence from a
broken source is never reported as safe.

## Known limits

- **The default policy is cautious.** With the default weights, `Malicious`
  needs every signal at once. The strongest result without one of them is 83, so
  a serious threat can stop at `Review`.
- **Bulk file changes alone are not flagged.** They score 20, because builds and
  backups do the same thing. Ransomware that only rewrites files would therefore
  be missed by this layer.
- The scores are tested against made-up event sequences, not live malware.

## Where to start reading

| File | What it does |
| --- | --- |
| [`BehaviorCorrelationEngine.cs`](src/UtoAegis.Core/Behavior/BehaviorCorrelationEngine.cs) | Turns events into signals, a score and a verdict |
| [`BehaviorScoringPolicy.cs`](src/UtoAegis.Core/Behavior/BehaviorScoringPolicy.cs) | The weights, caps and thresholds |
| [`BoundedBehaviorEventIngestor.cs`](src/UtoAegis.Core/Behavior/BoundedBehaviorEventIngestor.cs) | A limited queue that reports lost events instead of hiding them |
| [`WindowsKernelBehaviorSource.cs`](src/UtoAegis.Infrastructure/Behavior/WindowsKernelBehaviorSource.cs) | Collects the events from Windows |

The [behavioral detection guide](docs/behavioral-telemetry-and-detection.md)
covers the privacy limits and design decisions.

## How I built this

UtoAegis began as a [small file hash scanner](https://github.com/Utopias187/UtoAegis-Behavioral-Detection/commit/6d20474) and kept growing. I wanted to learn how endpoint security works by building it, move into security work, and end up with a real product.

**Decisions**

- **"Unknown" never means "safe".** A file that matches nothing is reported as having no known threat, and missing data lowers confidence instead of passing quietly.
- **Watch first, act later.** The Windows service only observes by default. Quarantine has to be turned on.
- **Separate permissions.** The part that downloads updates can write threat data. The part that scans files can only read it.
- **No home-made YARA.** I looked at YARA-X for richer rules. Shipping and isolating a native library deserved its own milestone, and I didn't want to write a partial copy of its language. The engine matches exact bytes for now, and YARA-X can be added behind the same interface.

**What went wrong**

- **The scanner needed access it didn't have.** Checking for new threat data reused a status check that opens the updater's lock file for writing, so the read-only service could fail on its first check. An audit after that milestone caught it. [The fix](https://github.com/Utopias187/UtoAegis-Behavioral-Detection/commit/42e43a4) is a separate read-only path, with a test that holds the updater's lock while it runs.
- **A badly timed interruption could break the security log.** If cleanup stopped halfway, leftover old records were treated as part of the log at the next start. [Cleanup now recovers](https://github.com/Utopias187/UtoAegis-Behavioral-Detection/commit/2476efc), and a test recreates that interruption.

**AI tools:** they wrote roughly half of the code, and I wrote the other half. The same automated tests run on all of it.

The [development journal](docs/development-journal.md) has the full record, milestone by milestone.

## The rest of UtoAegis

This repository also contains the 17 milestones before this one, described below.

UtoAegis is an incrementally developed Windows endpoint-security product. It
currently combines safe SHA-256 hashing, a versioned local reputation database,
streaming exact-byte signature detection, bounded directory traversal, and
opt-in structured scan history, real-time directory monitoring, and reversible
quarantine. A supervised Windows service adds health and detection events plus
an explicit response policy. Authenticated threat bundles add signed, staged,
rollback-protected updates for both reputation and signature content. UtoAegis
also includes a separately privileged Windows updater that retrieves those
bundles over a bounded HTTPS channel, retries transient failures, records rollout
telemetry, and limits retained versions. The monitor and updater write separate,
bounded, tamper-evident telemetry chains; an independently privileged forwarder
delivers them to an authenticated HTTPS collector using durable checkpoints.
UtoAegis does not execute scanned files, and the monitoring service defaults to
observe-only behavior. The monitor reverifies and atomically adopts newly active
content without a service restart. Release tooling produces locked,
dual-architecture bundles with a CycloneDX SBOM, exact integrity inventory,
production signing boundary, and transactional upgrade or rollback workflow.
Authenticated runtime-policy bundles bind response behavior, protected service
configuration, executable hashes, and selected ACLs. A separate scheduled Guard
audits those values, emits tamper telemetry, and performs only explicitly signed,
rate-limited repairs.

Implementation decisions and verification notes are recorded in the
[development journal](docs/development-journal.md).
Deployment and trust operations for unattended updates are in the
[production updater guide](docs/production-threat-updater.md).
Live detector replacement is documented in the
[live reload guide](docs/live-threat-content-reloading.md).
Telemetry deployment and collector integration are documented in the
[security telemetry guide](docs/security-telemetry.md).
Release signing, verification, and upgrades are documented in the
[signed release guide](docs/signed-releases-and-upgrades.md).
Runtime policy creation, Guard deployment, drift handling, and recovery are in
the [runtime integrity guide](docs/authenticated-runtime-policy-and-integrity-guard.md).
The Milestone 15 enrollment protocol, trust boundaries, rollout model, and
privacy limits are in the
[endpoint enrollment guide](docs/endpoint-enrollment-and-policy-distribution.md).
Explainable verdicts, confidence, policy thresholds, and calibration are in the
[risk scoring operator guide](docs/explainable-risk-scoring.md).
Milestone 18 collection limits, privacy controls, event vocabulary, and failure
semantics are in the
[behavioral telemetry and detection guide](docs/behavioral-telemetry-and-detection.md).

## Current architecture

- `UtoAegis.Core` contains file, directory, history, monitoring, and quarantine
  contracts, result models, validation, orchestration, and hash, reputation,
  and signature engines. It has no SQLite dependency.
- `UtoAegis.Infrastructure` contains separate SQLite reputation and scan-history
  stores, strict JSON Lines readers, the bounded filesystem event source, and
  the restricted filesystem quarantine vault. It also owns the bounded Windows
  ETW normalization boundary and verifies, stages, and atomically activates
  signed threat-content bundles.
- `UtoAegis.Cli` handles commands, cancellation, structured logs, output, and
  process exit codes.
- `UtoAegis.Service` hosts the monitor under Windows Service Control Manager,
  validates deployment boundaries, emits Event Log health and detection events,
  and applies the configured response policy.
- `UtoAegis.Updater` is a separate Windows worker with write access to managed
  content. It performs HTTPS retrieval, authenticated activation, retention,
  retry/backoff, key-policy enforcement, and local rollout telemetry.
- `UtoAegis.Telemetry` is a separate Windows worker with read-only access to
  producer spools and a collector authentication key. It verifies each retained
  chain, signs bounded HTTPS batches, and advances per-source checkpoints only
  after an exact collector acknowledgement.
- `UtoAegis.Guard` is a one-shot Windows integrity auditor intended for a
  protected SYSTEM scheduled task. It verifies authenticated policy, audits SCM
  configuration, executable hashes, and owner/group/DACL state, and applies only
  bounded policy-authorized repair.

```text
directory -> bounded traversal -> regular file paths -|
single file ------------------------------------------|-> composite file scanner
                                                       |-> SHA-256 -> reputation
                                                       |-> fixed-byte signatures
                                                       |-> bounded PE risk scoring
                                                       |-> exact-first final verdict
                                                       |-> one explicit file result
                                                       |-> optional history store
filesystem events -> bounded queue -> debounce --------|
                         | overflow -> recovery directory scan
detection result -> allowlists -> observe / dry run / bounded quarantine
                                         |-> identity recheck -> restricted vault
Windows SCM -> supervised service -> health and detection events
Windows kernel ETW -> bounded privacy normalization -> behavioral correlation
                                       |-> summary history + health telemetry
restricted vault -> integrity check -> no-overwrite restore
offline signer -> signed bundle -> verify + stage -> atomic active pointer
                                               |-> last-known-good rollback
ring-specific HTTPS channel -> privileged updater -> verified content store
                                      |-> retry/backoff + retention + telemetry
read-only monitor -> poll pointer -> reverify -> atomic detector generation swap
                                  | failure -> retain last-known-good generation
monitor + updater -> separate bounded hash chains -> read-only forwarder
                                                    |-> HMAC-authenticated HTTPS
                                                    |-> exact ack -> checkpoint
locked source -> dual-architecture publish -> SBOM + exact file inventory
                                      |-> Authenticode + detached CMS signature
                                      |-> staged validation -> switch / rollback
offline policy signer -> exact signed runtime policy -> monitor response rules
                                             |-> SYSTEM scheduled integrity Guard
                                             |-> SCM + executable + ACL audit
                                             |-> bounded recovery + guard telemetry
```

`Unknown` means only that the digest is absent from the configured database. It
must never be interpreted as proof that a file is safe.

## Build and test

Prerequisite: a .NET 10 SDK compatible with the policy in `global.json`.

```powershell
dotnet restore UtoAegis.slnx --locked-mode
dotnet build UtoAegis.slnx --no-restore --configuration Release
dotnet test UtoAegis.slnx --no-build --configuration Release
```

Package versions are managed centrally in `Directory.Packages.props`, and each
project commits a NuGet lock file. Restore audits direct and transitive packages;
known vulnerability advisories fail the build. GitHub Actions repeats the locked
restore, release build, tests, and vulnerability report for every push to `main`
and every pull request.

## File scanning

Hash a file without performing a reputation lookup:

```powershell
dotnet run --project src/UtoAegis.Cli -- scan README.md
```

Import the harmless demonstration feed and scan its matching test file:

```powershell
dotnet run --project src/UtoAegis.Cli -- import-hashes `
  --database data/reputation.db samples/indicators.example.jsonl

dotnet run --project src/UtoAegis.Cli -- scan `
  --database data/reputation.db samples/harmless-test-file.txt
```

The example deliberately classifies a harmless text fixture as malicious. This
tests the match path without requiring real malware. Never merge the sample feed
into a production indicator database.

Add `--json` for machine-readable output or `--quiet` to suppress operational
JSON Lines logs on standard error.

Every successful hash scan also performs verdict-neutral PE analysis. Non-PE
files are recorded normally; PE files add bounded headers, sections,
directories, managed metadata, certificate, and overlay facts to JSON output,
history, and operational telemetry. These structural facts do not change the
malware verdict until the explainable scoring stage in Milestone 17.

Run the harmless signature example by itself or alongside reputation scanning:

```powershell
dotnet run --project src/UtoAegis.Cli -- scan `
  --signatures samples/signatures.example.jsonl samples/harmless-test-file.txt

dotnet run --project src/UtoAegis.Cli -- scan `
  --database data/reputation.db `
  --signatures samples/signatures.example.jsonl `
  samples/harmless-test-file.txt
```

## Directory scanning

Scan only the regular files immediately inside a directory:

```powershell
dotnet run --project src/UtoAegis.Cli -- scan-directory samples
```

Recursion is opt-in. The same reputation and signature stages can be applied to
every discovered file with bounded parallelism:

```powershell
dotnet run --project src/UtoAegis.Cli -- scan-directory `
  --recursive `
  --max-concurrency 4 `
  --database data/reputation.db `
  --signatures samples/signatures.example.jsonl `
  samples
```

The scanner does not follow reparse points. It discovers a bounded file set,
sorts results deterministically, and continues after individual file failures.
The default limits are 100,000 files, 50,000 directories, a traversal depth of
64, and four concurrent file scans. The library also enforces absolute maxima
of 1,000,000 files, 250,000 directories, depth 256, and concurrency 32.

Configured signature and reputation database files, including SQLite `-wal`
and `-shm` files, are excluded when they are inside the requested directory.
Every exclusion or skipped entry is reported, which makes the overall result
`Partial` instead of implying complete coverage. `--json` returns a structured
summary, issues, and every per-file result.

## Real-time file monitoring

Start the watcher before the initial directory scan, then scan files as they
are created, changed, or renamed:

```powershell
dotnet run --project src/UtoAegis.Cli -- monitor `
  --recursive `
  --database data/reputation.db `
  --signatures samples/signatures.example.jsonl `
  --history data/history.db `
  samples
```

The monitor runs until Ctrl+C. Events for the same path are debounced for 500
milliseconds by default, and the managed event queue is capped at 4,096 items.
Use `--debounce-ms` and `--queue-capacity` to tune those limits. Recovery scans
reuse `--max-concurrency`, whose default is four.

Both the operating-system watcher buffer and the managed queue can overflow.
An overflow is reported as an issue, pending per-file events are discarded, and
a full directory recovery scan runs so event loss is never treated as complete
coverage. Source errors remain visible but do not silently become detections.
Configured rule, reputation, and history files plus their SQLite sidecars are
excluded at the watcher and scanner boundaries to prevent self-triggering loops.

With `--json`, standard output is a JSON Lines stream containing a separate
`recoveryScan`, `fileScan`, or `monitorIssue` object for each result. Requested
history is appended per scan. Operational JSON Lines logs remain on standard
error and can be suppressed with `--quiet`.

## Authenticated threat-intelligence updates

Milestone 9 replaces manual detection-file replacement with a signed bundle
workflow. Each bundle contains an exact-byte `manifest.json`, a detached ECDSA
P-256/SHA-256 signature, and both JSON Lines payloads. The manifest binds their
lengths and SHA-256 digests to a version, signing-key ID, validity window, and
strictly increasing sequence number.

Create bundles only on an offline or otherwise controlled publishing system.
The private key is required by the builder but is never accepted by UtoAegis:

```powershell
pwsh ./scripts/windows/New-UtoAegisThreatBundle.ps1 `
  -IndicatorsPath ./reviewed/indicators.jsonl `
  -SignaturesPath ./reviewed/signatures.jsonl `
  -Version '2026.10.17.1' `
  -Sequence 42 `
  -KeyId 'production-2026' `
  -PrivateKeyPath 'D:\OfflineKeys\production-2026.private.pem' `
  -OutputDirectory 'D:\Bundles\2026.10.17.1'
```

Copy the resulting directory to the endpoint, then apply and inspect it with
the published operator CLI:

```powershell
& 'C:\Program Files\UtoAegis\tools\utoaegis.exe' updates apply `
  --store 'C:\ProgramData\UtoAegis\Content' `
  --trusted-key 'production-2026=C:\ProgramData\UtoAegis\Policy\production-2026.public.pem' `
  'D:\Incoming\2026.10.17.1'

& 'C:\Program Files\UtoAegis\tools\utoaegis.exe' updates status `
  --store 'C:\ProgramData\UtoAegis\Content'
```

The apply command rejects unknown keys, bad signatures, malformed manifests,
expired or excessively long validity windows, non-increasing sequences,
payload mismatches, unexpected files, and invalid feed records. It builds a
fresh reputation database inside a same-volume staging directory and replaces
only the small state pointer after all checks pass. `updates rollback` reverifies
the previous signed version before switching back and preserves the highest
accepted sequence, so a later replay cannot bypass rollback protection.

See the [authenticated update guide](docs/authenticated-threat-updates.md) for
the bundle schema, publisher workflow, service configuration, recovery steps,
key-rotation guidance, and remaining trust assumptions.

## Windows background service

`UtoAegis.Service` runs the same bounded monitoring pipeline under Windows
Service Control Manager. Configuration is rejected before startup when paths,
queue limits, response limits, or privilege boundaries are unsafe. Observe-only
is the default; `DryRunQuarantine` records what would happen, and `Quarantine`
requires explicit configuration and an external vault while supporting hash and
path allowlists and enforcing a bounded action rate.

The lifecycle scripts publish, validate, install, inspect, and remove the
service. Installation uses the managed virtual account `NT SERVICE\UtoAegis`,
grants read/execute access to the monitored tree, and adds only `Delete child`
when quarantine mode is explicitly enabled. Service health, recovery scans,
detections, decisions, and operational failures are written to the Windows
Application event log.

See the [Windows service deployment guide](docs/windows-service.md) for the
configuration schema, protected directory layout, staged rollout, commands,
recovery workflow, and current limitations.

## Quarantine and recovery

Quarantine is an explicit command and requires at least one configured detector.
The file is scanned first and is not moved unless that complete scan reports a
hash-reputation or signature match:

```powershell
Copy-Item samples/harmless-test-file.txt harmless-quarantine-test.txt

dotnet run --project src/UtoAegis.Cli -- quarantine add `
  --vault data/quarantine `
  --signatures samples/signatures.example.jsonl `
  --history data/history.db `
  harmless-quarantine-test.txt
```

The demonstration rule deliberately matches harmless text. Do not test this
workflow with real malware.

The vault reopens the detected file through a Windows handle, prevents new
write or delete sharing, recomputes SHA-256 and length through that exact handle,
flushes the payload and recovery metadata, and only then marks the same handle
for deletion. If identity changed after scanning, the source is preserved and
quarantine fails.

Inspect and restore entries with their canonical quarantine ID:

```powershell
dotnet run --project src/UtoAegis.Cli -- quarantine list `
  --vault data/quarantine --limit 25

dotnet run --project src/UtoAegis.Cli -- quarantine show `
  --vault data/quarantine <quarantine-id>

dotnet run --project src/UtoAegis.Cli -- quarantine restore `
  --vault data/quarantine `
  --destination restored-quarantine-test.txt `
  <quarantine-id>
```

Restore verifies the retained payload's SHA-256 and length, rejects reparse-point
destination paths, and never overwrites a file or directory. The payload remains
in the vault after restore for recovery evidence; there is no purge command yet.

On Windows, vault ACL inheritance is disabled. Access is limited to the current
user, Local System, and administrators, and the current user receives an
explicit execute deny on inherited files. Payloads also use the hidden,
read-only `.uaq` extension. The vault is not encrypted or tamper-evident, so its
directory still requires normal host and backup protections.

## Detection history and structured logs

History is disabled unless `--history` is supplied. Keep its SQLite database
separate from the reputation database:

```powershell
dotnet run --project src/UtoAegis.Cli -- scan `
  --history data/history.db README.md

dotnet run --project src/UtoAegis.Cli -- scan-directory `
  --recursive --history data/history.db samples
```

Each stored scan has a correlation ID and includes its target, timestamps,
outcome, per-file hashes and detection signals, signature matches, failures,
and traversal issues. Recent summaries and full records can be queried in human
or JSON form:

```powershell
dotnet run --project src/UtoAegis.Cli -- history list `
  --history data/history.db --limit 25

dotnet run --project src/UtoAegis.Cli -- history show `
  --history data/history.db <scan-id>
```

Retention is an explicit operator action. This deletes complete scan records
and their related file, match, and issue rows in one cascading operation:

```powershell
dotnet run --project src/UtoAegis.Cli -- history prune `
  --history data/history.db --older-than-days 30
```

Operational JSON Lines logs are written to standard error and share the same
scan ID. `--quiet` suppresses those logs but does not disable requested history
storage or hide errors. History databases and SQLite sidecars inside a scanned
directory are excluded and reported rather than scanned as ordinary files.

## Indicator format

Imports use one JSON object per line:

```json
{"sha256":"64 lowercase or uppercase hexadecimal characters","classification":"Malware","source":"feed-name","malwareFamily":"Optional.Family","firstSeenUtc":"2026-10-02T00:00:00Z"}
```

Required fields:

- `sha256`: exactly 64 hexadecimal characters; stored lowercase.
- `source`: 1–200 printable characters.

Optional fields:

- `classification`: currently only `Malware`; omitted values default to it.
- `malwareFamily`: up to 200 printable characters.
- `firstSeenUtc`: an ISO 8601 timestamp.

The reader rejects unknown or duplicate JSON properties, malformed hashes,
control characters, conflicting duplicate indicators, lines over 16 KiB, files
over 128 MiB, and imports over 250,000 unique indicators. The full input is
validated before the database transaction starts.

## Signature format

Signature rules also use one JSON object per line:

```json
{"id":"demo.marker","name":"Harmless test marker","source":"local-demo","hexPattern":"55746f4165676973"}
```

- `id`: 1–128 ASCII letters, digits, dots, underscores, or hyphens; starts with
  a letter or digit and is unique without regard to case.
- `name` and `source`: 1–200 printable characters.
- `hexPattern`: 8–1024 exact bytes encoded as hexadecimal without separators.

The reader rejects malformed UTF-8, comments, trailing commas, unknown or
duplicate properties, conflicting rule IDs, lines over 8 KiB, files over 16
MiB, and more than 1,024 unique rules. Identical duplicate rules are counted
and ignored.

`fixed-byte-v1` is deliberately narrow: matching is case-sensitive and
contiguous, with no wildcards, regular expressions, or boolean conditions. A
`NoMatch` result means only that none of the configured rules matched; it is not
a clean-file verdict.

## Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Operation succeeded; a reputation lookup may be `Unknown`. |
| `2` | Invalid command-line usage. |
| `3` | The file could not be hashed. |
| `4` | Hashing succeeded but reputation lookup failed. |
| `5` | Indicator import or database initialization failed. |
| `6` | Signature rules could not load or signature scanning failed. |
| `7` | Directory traversal could not start or exceeded a safety limit. |
| `8` | Directory scan completed partially without a detection. |
| `9` | Requested history initialization, storage, or management failed. |
| `10` | A malicious-hash or signature match was detected in a complete scan. |
| `11` | A detection occurred, but the directory scan was partial. |
| `12` | A detection occurred, but its requested history record could not be stored. |
| `13` | Real-time monitoring could not start or failed because of a filesystem operation. |
| `14` | A detected file was successfully quarantined. |
| `15` | Quarantine storage or management failed. |
| `16` | Restore failed or was refused to avoid an overwrite or integrity violation. |
| `130` | Operation was cancelled. |

## Security review

- Scanned files are opened read-only, streamed, and never interpreted or
  executed. Size and last-write metadata are checked within each scan and
  across the combined hash/signature workflow.
- Signature patterns and rule collections have explicit size limits. Rented
  scan buffers are cleared before returning to the shared pool.
- A rule match is evidence, not proof of maliciousness. Rule provenance,
  quality review, and false-positive testing remain operational requirements.
- Imports use parameterized SQL and one transaction. A failed record rolls back
  the complete batch rather than leaving partial threat data.
- The SQLite schema is versioned with `PRAGMA user_version`, uses strict typing,
  and indexes SHA-256 as its primary key.
- The database is integrity-sensitive. This milestone does not sign indicator
  feeds or the database, so only trusted operators should be able to replace or
  modify them.
- Every quarantine action revalidates the expected hash and length through the
  exact Windows handle used for removal. Path and metadata checks alone are not
  treated as authorization to change a file.
- Directory scans reject a reparse-point root, never follow discovered reparse
  points, and revalidate entries immediately before scanning. These controls
  reduce traversal and replacement races but cannot eliminate filesystem
  time-of-check/time-of-use risk.
- Directory discovery and retained results use memory proportional to the
  bounded file count. The scanner refuses to scan a partial discovery set when
  a hard file or directory limit is exceeded.
- Scan history uses its own identified, versioned SQLite schema with strict
  tables, foreign keys, parameterized writes, and one transaction per record.
  Duplicate scan IDs are rejected instead of replacing audit data.
- History is opt-in because it stores sensitive paths, hashes, rule metadata,
  and failure details. The database is neither encrypted nor tamper-evident;
  operators must restrict file access, back it up appropriately, and apply a
  retention policy with `history prune`.
- Paths in logs can disclose usernames or directory structures. Production log
  storage needs access controls and a retention policy.
- Real-time monitoring starts the watcher before its initial scan, debounces
  bursts, bounds its managed queue, and converts watcher or queue overflow into
  an explicit recovery scan. Filesystems can still coalesce, reorder, or delay
  notifications, so the watcher is a best-effort signal rather than an audit
  log or transactional snapshot.
- Changed entries are revalidated as regular files inside the monitored root
  immediately before scanning. Reparse points are not followed, but replacement
  races remain possible after validation.
- CLI detection remains observational unless the operator invokes `quarantine
  add`. The Windows service is observe-only by default; automatic quarantine
  requires an administrator-controlled policy and installation layout. Hash and
  path allowlists are evaluated before dry-run or quarantine behavior, and a
  sliding-window rate limit bounds attempted actions.
- The service uses a passwordless `NT SERVICE\UtoAegis` virtual account. Its
  executable and policy inputs are read-only, writable state stays outside the
  monitored tree, and quarantine mode receives delete-child rather than general
  write access to that tree. An administrator or compromised service process
  remains inside the host trust boundary.
- Managed content changes are reverified before an immutable scanner generation
  is atomically published. A rejected candidate leaves the last-known-good
  generation active, and read leases keep files available to in-flight scans.
- Quarantine requires a completed detection and rechecks the expected SHA-256
  and length through the exact Windows file handle used for removal. This closes
  the path replacement window between validation and deletion on Windows.
- Vault payloads inherit a current-user execute deny and restricted ACL. Local
  administrators and Local System retain recovery access. Non-Windows builds do
  not provide the same handle-deletion or Windows ACL guarantees.
- Restore verifies payload integrity, refuses overwrite, rejects reparse-point
  destination segments, and records a pending state so a completed copy can be
  reconciled after interruption.
- Vault metadata is structured and atomically replaced but is not signed. ACLs
  reduce accidental or unprivileged modification; they do not make the vault
  trustworthy after administrator compromise.
- A repeated hash import updates its stored source metadata. Source trust and
  multi-source consensus are intentionally deferred until threat-intelligence
  integration.

## Milestone status

### Milestone 1 — File hash scanner

- [x] Correct SHA-256 hashing for known and empty files.
- [x] Streaming file access, cancellation, explicit failures, and structured logs.
- [x] Automated correctness and failure-path tests.

### Milestone 2 — Malware hash database

- [x] Versioned SQLite schema behind `IHashReputationStore`.
- [x] Transactional, parameterized, idempotent indicator imports.
- [x] Strict validation for hashes and untrusted JSON Lines input.
- [x] Explicit `Malicious`, `Unknown`, and `LookupFailed` outcomes.
- [x] Source, classification, family, first-seen, and update metadata.
- [x] Corruption, rollback, schema-version, and duplicate-input tests.
- [x] CLI import and reputation-aware scanning workflows.
- [x] Performance smoke test with 10,001 synthetic indicators.

### Platform foundation

- [x] Upgraded all projects to .NET 10 LTS.
- [x] Centralized package versions and committed dependency lock files.
- [x] Enabled auditing for direct and transitive NuGet dependencies.
- [x] Added GitHub Actions build and test validation.
- [x] Added weekly Dependabot checks for NuGet and GitHub Actions.

### Milestone 3 — Signature scanner

- [x] Added a stable `ISignatureScanner` boundary and explicit result statuses.
- [x] Added a bounded, streaming fixed-byte engine with boundary-safe matching.
- [x] Added a strict JSON Lines rule loader and harmless example rule.
- [x] Integrated optional signature scanning into human and JSON CLI output.
- [x] Added detection, no-match, failure, cancellation, mutation, and parser tests.
- [x] Added a 16 MiB / 32-rule performance smoke test.

### Milestone 4 — Directory scanner

- [x] Added a reusable composite per-file detection pipeline.
- [x] Added nonrecursive scanning with explicit opt-in recursion.
- [x] Bounded traversal depth, file count, directory count, and concurrency.
- [x] Rejected or skipped reparse points and revalidated files before scanning.
- [x] Preserved deterministic per-file results, traversal issues, and summaries.
- [x] Added human and JSON CLI output with distinct partial-result exit codes.
- [x] Added race, failure, limit, cancellation, and 1,000-file smoke tests.

### Milestone 5 — Detection history and structured logging

- [x] Added storage-neutral history contracts and explicit scan outcomes.
- [x] Added an identified, versioned SQLite history schema separate from reputation data.
- [x] Stored scans, file results, signature matches, and traversal issues atomically.
- [x] Added opt-in capture plus list, show, and age-based prune commands.
- [x] Correlated JSON Lines events and stored records with one scan ID.
- [x] Added explicit history-failure exit codes without losing detection signals.
- [x] Added rollback, identity, consistency, retention, and 2,000-file smoke tests.

### Milestone 6 — Real-time file monitoring

- [x] Added an event-source boundary and Windows filesystem watcher adapter.
- [x] Started watching before the initial recovery scan to reduce startup gaps.
- [x] Added per-path debounce and bounded, configurable event buffering.
- [x] Converted operating-system and managed-queue overflow into visible recovery scans.
- [x] Revalidated paths, rejected reparse points, and excluded scanner data files.
- [x] Added human and JSON Lines output, correlated logs, and opt-in history capture.
- [x] Added event, overflow, exclusion, cancellation, CLI, and live watcher tests.

### Milestone 7 — Safe quarantine and recovery

- [x] Added storage-neutral quarantine, entry, result, and restoration contracts.
- [x] Required completed detector evidence, expected SHA-256, and expected length.
- [x] Revalidated and removed the exact opened Windows file handle.
- [x] Added a restricted vault with inherited execute denial and `.uaq` payloads.
- [x] Flushed payload and atomic metadata before removing the source.
- [x] Verified payload integrity and refused destination overwrite during restore.
- [x] Added pending-restore reconciliation for interruption recovery.
- [x] Added add, list, show, and restore CLI workflows with JSON and exit codes.
- [x] Added ACL, corruption, identity-race, overwrite, recovery, and live CLI tests.

### Milestone 8 — Supervised Windows monitoring service

- [x] Added an independently tested response-policy boundary.
- [x] Kept service response observe-only by default and added dry-run behavior.
- [x] Added hash and path-prefix allowlists plus a bounded action rate.
- [x] Added a .NET 10 Windows Service host with startup configuration validation.
- [x] Added health, recovery, detection, decision, and failure Event Log events.
- [x] Added a virtual service account and mode-specific least-privilege ACLs.
- [x] Isolated trusted signature policy from service-writable operational state.
- [x] Added publish, install, status, and recoverable removal scripts.

### Milestone 9 — Authenticated threat-intelligence updates

- [x] Defined a bounded manifest for indicator and byte-signature payloads.
- [x] Added detached ECDSA P-256/SHA-256 verification with public-key-only trust stores.
- [x] Bound payload names, lengths, and SHA-256 digests to exact manifest bytes.
- [x] Rejected stale, future, expired, unknown-key, and non-increasing updates.
- [x] Added strict staging and fresh reputation-database construction.
- [x] Added atomic activation with a persistent anti-rollback sequence floor.
- [x] Added reverified last-known-good rollback without lowering that floor.
- [x] Added operator CLI commands, offline bundle tooling, and service startup consumption.
- [x] Kept the service read-only to the content store and private keys off endpoints.

### Milestone 10 — Production threat-intelligence updater

- [x] Added a separately privileged .NET 10 Windows updater worker.
- [x] Required fixed HTTPS channel URLs and exact final response URIs.
- [x] Disabled redirects, cookies, and content decompression in the production client.
- [x] Authenticated bounded metadata before downloading either signed payload.
- [x] Added transient-only retry with capped exponential backoff.
- [x] Added deployment and rollout-ring telemetry in bounded JSON Lines records.
- [x] Added explicit Trusted and Revoked signing-key policy for rotation.
- [x] Preserved active and rollback content while bounding retained versions.
- [x] Added one-shot, validate-only, publish, install, status, and removal workflows.
- [x] Kept the endpoint monitoring service read-only to managed content.

### Milestone 11 — Live threat-intelligence reloading

- [x] Added bounded polling for managed-content pointer changes.
- [x] Reverified signatures, payload hashes, strict feeds, and the derived database.
- [x] Built complete candidate scanners before making them visible to scans.
- [x] Atomically swapped immutable scanner generations without mixed-stage scans.
- [x] Retained the last-known-good generation when candidate validation failed.
- [x] Kept in-flight generations leased until their final scan completed.
- [x] Taught retention pruning to preserve and report leased generations.
- [x] Added reload, rejection, expiry, and content-health Event Log telemetry.
- [x] Preserved the monitor's read-only content-store permissions.

### Milestone 12 — Tamper-evident security telemetry

- [x] Added independent, bounded monitor and updater telemetry spools.
- [x] Chained canonical event envelopes with sequence numbers and SHA-256 hashes.
- [x] Made retention gaps, record changes, and checkpoint mismatches explicit.
- [x] Added atomic, monotonic per-source delivery checkpoints.
- [x] Added a separately privileged .NET 10 Windows forwarding service.
- [x] Required HTTPS and HMAC-SHA256 authentication for every bounded batch.
- [x] Disabled redirects, cookies, and transparent response decompression.
- [x] Required an exact sequence-and-hash acknowledgement before checkpointing.
- [x] Added least-privilege publish, install, status, and removal workflows.
- [x] Added tamper, pruning, authentication, acknowledgement, and retry tests.

### Milestone 13 — Signed releases and deployment hardening

- [x] Bound `win-x64` and `win-arm64` publishing to committed NuGet lock graphs.
- [x] Added a CycloneDX 1.7 SBOM derived from production dependency locks.
- [x] Added a strict path, length, and SHA-256 release inventory.
- [x] Added SHA-256 Authenticode and RFC 3161 timestamping for owned binaries.
- [x] Added a detached CMS signature covering the complete release inventory.
- [x] Required explicit signer-thumbprint allowlisting during verification.
- [x] Added deterministic ZIP construction and an adjacent archive checksum.
- [x] Added side-effect-free upgrade planning and staged configuration checks.
- [x] Added transactional SCM switching with automatic failure rollback.
- [x] Added bounded version retention, explicit rollback, and recovery testing.
- [x] Added a manual environment-scoped workflow that creates draft releases.

### Milestone 14 — Authenticated runtime policy and integrity guard

- [x] Added strict ECDSA P-256 runtime-policy bundles and public-key trust.
- [x] Persisted sequence and manifest-hash state to reject rollback and equivocation.
- [x] Replaced locally editable monitor response rules with authenticated policy.
- [x] Added SCM path, account, start-mode, and executable-hash auditing.
- [x] Added owner, group, and DACL drift detection for protected paths.
- [x] Isolated privileged auditing and repair in a one-shot scheduled Guard.
- [x] Required both signed authorization and explicit installation opt-in for repair.
- [x] Bounded recovery attempts with persistent, fail-closed state.
- [x] Restarted previously running services after authenticated SCM correction.
- [x] Added an independent Guard telemetry chain and forwarder source.
- [x] Added baseline export, offline signing, install, status, and removal workflows.
- [x] Added policy tamper, expiry, rollback, recovery, and rate-limit tests.

### Milestone 15 — Endpoint enrollment and policy distribution

- [x] Create non-exportable per-device identity and durable enrollment state.
- [x] Authenticate and replay-bind every management request.
- [x] Consume one-time bootstrap credentials during enrollment.
- [x] Enforce rollout-ring authorization on signed runtime policy.
- [x] Persist revocation generation and fail closed for revoked credentials.
- [x] Add durable exact-policy acknowledgement and bounded fleet health.
- [x] Add Windows installation, recovery, rotation, and removal workflows.
- [x] Add integration tests, release packaging, and operator documentation.

### Milestone 16 — Static PE executable analysis

- [x] Add bounded PE recognition and strict header extraction.
- [x] Validate sections, ranges, overlaps, mappings, and entropy facts.
- [x] Traverse imports, delay imports, exports, and resources safely.
- [x] Extract debug, TLS, load-configuration, relocation, and exception facts.
- [x] Add managed metadata, certificate-table facts, and overlay analysis.
- [x] Integrate PE facts into scanning, CLI JSON, history, and telemetry.
- [x] Add malformed corpus, regression coverage, packaging, and documentation.

### Milestone 17 — Explainable risk scoring and verdict aggregation

- [x] Define the verdict vocabulary, evidence contract, and trust boundary.
- [x] Extract normalized, bounded PE risk features with stable identifiers.
- [x] Add a versioned weighted policy, validation, and category caps.
- [x] Aggregate exact detectors and heuristics with explicit precedence.
- [x] Integrate assessments into scanning, CLI, history, and telemetry.
- [x] Add calibration, determinism, and false-positive regression coverage.
- [x] Add release packaging, operator documentation, and CI verification.

### Milestone 18 — Behavioral telemetry and detection

- [x] Define the event vocabulary, privacy/trust boundary, and retention limits.
- [x] Add bounded event ingestion, process identity, and provider health.
- [x] Add Windows event providers and privacy-preserving normalization.
- [x] Add deterministic behavioral correlation, scoring, and explanations.
- [x] Integrate service configuration, history, telemetry, and response policy.
- [x] Add attack/benign calibration, overload, and resource-bound coverage.
- [x] Add release packaging, operator documentation, and CI verification.

### Remaining product roadmap

- Milestone 19: desktop operator interface.
- Milestone 20: cloud intelligence/control-plane hardening and production pilot
  readiness.

## Ownership and license

UtoAegis is proprietary software. Public visibility, when provided, is for
portfolio evaluation only and does not grant permission to use, copy, modify,
redistribute, or commercially exploit the source code. All commercial use
rights are reserved exclusively to Francisco Jaimes. See [LICENSE](LICENSE) for
the complete terms and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for the
separate licenses governing external dependencies. The private
[ownership and copyright checklist](docs/ownership-and-copyright.md) records
the repository controls and formal registration steps.

Security reports should follow [SECURITY.md](SECURITY.md). Contributions are
governed by [CONTRIBUTING.md](CONTRIBUTING.md) and are not accepted without a
separate written ownership and licensing agreement.
