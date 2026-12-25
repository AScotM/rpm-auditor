# RPM Auditor 2.0.0

A Linux command-line inventory, verification and drift-analysis tool for RPM-based
systems, written in Go. Designed for Fedora, Fedora Rawhide, and RHEL-family
environments (Rocky, AlmaLinux, CentOS Stream, Oracle Linux).

The project favors explicit, inspectable audit evidence over opaque scoring.
There are no third-party Go dependencies, daemons, databases, or shell pipelines
in the application.

## Build

Requirements: Go 1.27 or newer, Linux, and the native RPM tools. DNF5 or DNF
is optional for transaction history and update availability.

```bash
go version
make check
make
./rpm-auditor --help
```

Alternatively:

```bash
go run . --format text
go build -trimpath -o rpm-auditor .
```

The source is divided into small modules; use `go run .` rather than
`go run main.go`.

## Usage

```bash
# Inventory and audit, with declared repository configuration
./rpm-auditor

# Package-only inventory; no DNF history or repository configuration
./rpm-auditor --repos=false --transactions=false

# JSON report
./rpm-auditor --format json --output audit.json

# Display selected packages
./rpm-auditor --package kernel --format text
./rpm-auditor --category security --format csv
./rpm-auditor --vendor Fedora --format ndjson

# Native RPM file verification (verification scriptlets disabled)
./rpm-auditor --verify --timeout 5m --format json

# DNF5 transaction details and update availability
./rpm-auditor --history-source dnf5 --history-depth 20 --check-updates --timeout 3m

# Audit on an older DNF system using its package log
./rpm-auditor --history-source log --dnf-log /var/log/dnf.rpm.log

# Save complete NEVRA inventory, then compare after maintenance
./rpm-auditor --save-baseline before.json --format json --output before-report.json
./rpm-auditor --compare before.json --save-baseline after.json --format json --output after-report.json

# Automation: fail on any warning, even if findings are hidden
./rpm-auditor --strict --level info --max-findings 20
```

### Main options

| Option | Default | Description |
| --- | --- | --- |
| `--format` | `text` | text, json, csv, or ndjson |
| `--output` | stdout | Atomically write a private report file |
| `--packages` | true | Collect installed package inventory and audit it |
| `--repos` | true | Inspect declared repository configuration |
| `--repo-dir` | /etc/yum.repos.d | Directory containing .repo files |
| `--transactions` | true | Collect recent package transaction records |
| `--history-source` | auto | Prefer DNF5 JSON; fall back to local DNF log if unavailable |
| `--history-depth` | 10 | Number of recent DNF5 transaction IDs to inspect |
| `--dnf-log` | auto | Specific text log; selects log source unless explicitly conflicting |
| `--dnf-history` | false | Request additional native history summary |
| `--verify` | false | File metadata and digest verification via RPM |
| `--check-updates` | false | Ask DNF whether updates are available |
| `--timeout` | 45s | Context deadline for collection and subprocesses |
| `--max-transactions` | 100 | Limit retained package transaction records |
| `--max-findings` | 1000 | Limit retained findings and verification records (each) |
| `--package`, `--vendor`, `--category` | none | Case-insensitive display filters for packages |
| `--level` | all | Display one finding level: info, warning, error |
| `--strict` | false | Exit 1 for any warning |
| `--compare` | none | Compare the full RPM inventory with a baseline |
| `--save-baseline` | none | Save the full RPM inventory as a versioned baseline |
| `--diagnostics` | false | Include bounded raw command previews; may disclose local details |
| `--quiet` | false | Suppress informational collection diagnostics on stderr |
| `--version` | | Print application version |

All Boolean flags accept Go flag syntax, such as `--repos=false`.

### Exit codes

- **0:** No audit errors; strict mode did not find warnings.
- **1:** Strict mode requested and at least one warning was found.
- **2:** Invalid arguments, fatal audit error, incomplete requested RPM
  inventory, canceled collection, baseline failure, or report write failure.

Optional collectors may be unavailable without causing exit 2. Inspect
`collection` even after a successful exit. Use strict mode to catch warnings
and check explicit collector states when an automation workflow requires
particular evidence.

## Audit design

- **Packages:** one bulk query using runtime RPM tag detection, modern
  JSON-escaped metadata fields when available, 64-bit installed size where
  supported, OpenPGP and legacy signature metadata presence, and a
  data-driven 122-category classifier.
- **Repositories:** parse local .repo sections, explicit enabled values,
  package and repository signature-check settings, duplicate identifiers,
  and URL transport indicators. Declared settings are not effective DNF
  policy after inheritance, overrides, and variable expansion.
- **Verification:** interpret the native RPM verification flags individually,
  including indeterminate checks, missing files, digest, permissions,
  ownership, timestamps and capabilities. Configuration changes are
  differentiated from other changes. Verification scriptlets are disabled.
- **History:** consume bounded DNF5 JSON transaction details when the
  supported interface is available; otherwise parse local DNF package log
  records. A log is not a complete transaction database.
- **Baselines:** SHA-256 over a sorted multiset of canonical NEVRA tuples
  (name, epoch, version, release and architecture), with absent epoch
  normalized to zero. Duplicate entries are preserved. Added/removed
  packages and unambiguous one-to-one version changes are reported.
  This fingerprint is an inventory identity, not proof of package integrity.

Package display filters never reduce the audited inventory or the saved
baseline. Severity counters are calculated independently of display filters
and retention caps, so strict mode cannot be bypassed by suppressing findings.
Incomplete inventories cannot be fingerprinted or saved as complete baselines.

## Formats and compatibility

Text is intended for interactive terminal inspection. JSON includes schema
version 2, inventory, collection states, findings, commands, summaries, and
optional verification and drift records. NDJSON emits independently parseable
typed records along with summary and collection records. CSV remains a
package-inventory-only export with the original package columns.

Version 1 array baselines can still be compared, with a warning that their
original inventory scope cannot be established. Version 2 baselines include
a schema, fingerprint algorithm and complete-inventory fingerprint. Do not
reuse the same file for comparison, saving, or report output. Outputs are
atomically replaced with mode 0600; existing symlink destinations are rejected.

## Operational boundaries

Default collection does not install, remove, or upgrade packages. Root is
not required for ordinary inventory collection, but permissions can limit
repository, history, and verification evidence. RPM verification may be
expensive; it is opt-in. The explicit update check may contact repositories
and refresh DNF metadata/cache, but does not install anything.

This is an inventory and audit aid, not a vulnerability scanner or package
authenticity verifier. A signature header indicates metadata presence only;
it does not establish a trusted cryptographic signature. File-verification
findings require administrative interpretation; locally customized files can
legitimately differ. Collection is not an atomic snapshot of concurrent RPM
transactions; run after package maintenance when possible.

Reports can contain hostnames, package metadata, repository paths and
verification paths. Raw command output is off by default. Parseable URL
credentials, query strings and fragments are removed from collected URL fields.
Review all reports before publishing or sharing them.

## Source layout

| File | Responsibility |
| --- | --- |
| `main.go` | CLI, validation, orchestration, exit status |
| `model.go` | Audit data model, findings and summary |
| `runner.go` | Bounded subprocess execution and injected runner |
| `system.go` | OS, RPM and DNF detection |
| `packages.go` | RPM queries, metadata parsing and package audit |
| `classification.go` | Data-driven package category rules |
| `repos.go` | Repository configuration and policy indicators |
| `verify.go` | RPM verification parser |
| `history.go` | DNF5 history, older logs and update checks |
| `baseline.go` | Canonical inventory hashing, drift, atomic files |
| `output.go` | Text, JSON, CSV and NDJSON writers |
| `auditor_test.go` | Reproducible tests with synthetic collector fixtures |

## Tests

```bash
make test
make vet
go test -cover ./...
```

Tests do not require root, modify the native package database, or require
network access. They cover query parsing, classifiers, collector failure
states, repository parsing, verification, transaction history, baseline
integrity, strict-mode accounting, and output formats.

## Reference interfaces

- [RPM query format](https://rpm.org/docs/latest/man/rpm-queryformat.7)
- [RPM command reference](https://rpm.org/docs/latest/man/rpm.8)
- [DNF5 history](https://dnf5.readthedocs.io/en/latest/commands/history.8.html)
- [DNF5 configuration](https://dnf5.readthedocs.io/en/latest/dnf5.conf.5.html)
- [DNF5 check-upgrade](https://dnf5.readthedocs.io/en/latest/commands/check-upgrade.8.html)

## License

GNU General Public License, version 3 or (at your option) any later version.
See LICENSE.
