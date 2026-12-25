# Changelog

## 2.0.0

### Architecture

- Split the monolithic implementation into focused and testable Go modules.
- Retained 122 classification categories, using a data-driven rule table.
- Target Go 1.27 with a standard-library-only implementation.
- Isolated native subprocess execution behind an injectable runner.

### Correctness

- Audit the full inventory regardless of package display filters.
- Count every finding by severity before applying display or retention limits.
- Give error exit status precedence over strict-mode warnings.
- Probe RPM query tags, prefer escaped string metadata, and use modern
  OpenPGP metadata plus recognized legacy signature indicators.
- Interpret verification mode, digest, ownership, capability and other
  markers separately; disable verification scriptlets.
- Use DNF5 JSON history where available and anchor older log parsing to
  actual package transaction records.
- Interpret declared repository booleans and both package GPG check names.

### Evidence and persistence

- Introduce report schema 2 with per-source completeness status.
- Fingerprint canonical NEVRA multisets, preserving duplicates and normalizing epochs.
- Refuse baseline operations on incomplete inventories.
- Compare before saving; reject collisions between input and output paths.
- Atomically write private report and baseline files.
- Keep command previews opt-in and redact parseable URL secrets.
- Add regression tests and build targets.

### Release validation

- Go 1.27.5: 20 automated tests passed; 73.3% statement coverage.
- Go vet and a CGO-disabled Linux/amd64 build passed.
- Native RPM 4.20.1: isolated synthetic package database smoke tests passed
  for inventory, baseline comparison, and missing-file verification.
- RPM 6 and DNF5 adapters exercised with reproducible fixtures; native
  Fedora Rawhide / DNF5 execution remains an integration check for the target host.
