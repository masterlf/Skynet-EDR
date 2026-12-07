# Changelog

## Unreleased

- Upgraded bundled SQLite through rusqlite 0.41.1 / libsqlite3-sys 0.39.1 to address RUSTSEC-2026-0459; no storage schema migration is required.
- Required serde_json 1.0.157 or newer to address RawValue validation and stack-exhaustion advisories RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
- Replaced deprecated serde_yaml and unmaintained unsafe-libyaml (RUSTSEC-2024-0449) with serde-saphyr deserialization, retaining strict rule validation and adding bounded input and redacted parse errors.
- Allowed candidate package CI to validate changed dependencies while retaining the accepted DEB identity check in the publication workflow. Existing published artifacts are unchanged; distributing these fixes requires a new release.

## 0.7.0-alpha.2 - 2026-08-16

- Added one fixed Hermes tool for the existing `EDR-MALWARE-001` rule; it accepts only the `malware-marker` enum, performs no arbitrary or external I/O, emits one canonical event through the existing local telemetry transport, and returns only a fixed redacted status.
- Exercised the default Hermes 0.20 deferred-tool path (`tool_search → tool_describe → tool_call`) through the real registry dispatcher; the handler emits the event directly and suppresses a duplicate when a runtime also invokes `post_tool_call`.
- Advanced canonical product, package, plugin, dashboard, workflow, and current documentation identity to `0.7.0-alpha.2`; Debian/RPM metadata uses `0.7.0~alpha.2` and Arch uses `0.7.0.alpha.2-1`.
- Kept the product passive and preserved the other six rule claims at their prior evidence level.

## 0.7.0-alpha.1 - 2026-08-16

- Ported fail-closed autonomous Hermes enrollment to the exact Ubuntu 24.04 amd64/systemd, Hermes 0.20.0, default-profile compatibility cell.
- Advanced canonical product, package, plugin, dashboard, workflow, and current documentation identity to `0.7.0-alpha.1`; Debian/RPM metadata uses `0.7.0~alpha.1` and Arch uses `0.7.0.alpha.1-1`.
- Preserved passive behavior, seven existing narrow detection claims, strict transaction rollback evidence, idempotence, bounded deadlines, redaction, and explicit complete-user-manager restart scope.

## 0.6.0 - 2026-08-15

- Promoted the v0.6.0-rc.1 passive evaluation baseline to stable SemVer identity without changing detection behavior, schemas, rules, dependencies, or capability claims.
- Advanced active product, plugin, dashboard, package, workflow, evidence, and documentation identities to `0.6.0`; DEB/RPM use `0.6.0` and Arch uses `0.6.0-1`.
- Made GitHub release publication select prerelease status from canonical product identity while preserving fail-closed tag, reviewed-notes, checksum, existing-release, and verified-tag gates.

## 0.6.0-rc.1 - 2026-08-12

- Promoted the beta.1 passive evaluation baseline to an RC identity without changing detection behavior, schemas, dependencies, or capability claims.
- Carried forward the evidence-output correction that rejects existing special files instead of replacing them.
- Advanced canonical product, plugin, package, browser-gate, current-evidence, workflow, and current-documentation identities; Debian/RPM use `0.6.0~rc.1` and Arch uses `0.6.0.rc.1-1`.

## 0.6.0-beta.1 - 2026-08-10

- Added the deterministic offline Threat Validation Suite, strict versioned scenario/evidence contracts, and fail-closed public matrix drift validation.
- Consolidated the existing S2 corpus into malicious, benign, hostile-malformed, and explicitly skipped evidence paths without adding detection behavior for fixture convenience.
- Published exact v0.6.0-beta.1 protection claims and limitations, integrated the bounded suite into CI/release gates, and advanced coherent product/package version surfaces.

## 0.6.0-alpha.3 - 2026-08-09

- Replaced the dashboard's copied ingestion-error allowlist with the bounded producer-owned category/degradation contract, including `alert_delivery`.
- Kept transport unavailable, status-contract incompatible, telemetry degraded, and healthy backend states visibly distinct.
- Advanced canonical product, plugin, package, and documentation identities to `0.6.0-alpha.3`; deployability remains gated by follow-up PR B and live deployment.

## 0.6.0-alpha.1 - 2026-08-09

- Added one compact server-redacted `skynet.alert.notice.v1` stdout line for each incident newly committed by continuous ingestion; duplicate replay emits no second notice.
- Made post-commit notice failure preserve the incident and producer ACK while incrementing `alert_delivery_errors_total` and degrading ingestion health.
- Extended release-version consistency checks to canonical SemVer prereleases and verified package metadata handling for the prerelease.

## 0.5.1 - 2026-08-09

- Added listing-only DEB inspection policy and banned privileged package extraction on live or persistent hosts.
- Added a read-only, fail-closed verifier for exact filesystem tuples, service-user access, real systemd process identity, installed executable identity, and status/risks/rules API contracts.
- Promoted the disposable Ubuntu DEB/systemd vertical smoke into PR and release workflows, including writable-state proof and an injected root-owned-state regression.
- Added a package-manager-only DEB deployment and rollback runbook; RPM, Arch, non-systemd, automatic repair, and database restore remain outside this hotfix's qualified boundary.

## 0.5.0 - 2026-08-06

- Added fail-closed, transactional Hermes 0.19.0 enrollment for the exact Ubuntu 24.04 amd64/systemd/default-profile compatibility cell, including package-owned payload validation and exact producer attestation.
- Added private root-owned enrollment state, non-destructive quarantine, durable manual-recovery evidence, and fail-closed drift handling without automatic purge.
- Bound successful enrollment to fresh process identities, protocol-v3 producer health, independent runtime nonces, and an exact persisted harmless canary receipt.
- Documented the account-wide systemd user-manager restart blast radius, the S3 trust boundary, and the mandatory exact-release-SHA disposable clean-host promotion gate.

## 0.4.1 - 2026-07-30

- Hardened authenticated continuous ingestion with exact per-event projection, pseudonymized correlation identities, transactional bounded EXFIL/MALWARE correlation, trigger-anchored linear two-step sequence evaluation, and collision-safe acknowledgements.
- Added bounded Hermes parameter/result classification metadata without persisting raw tool input or output.
- Added an outcome-gated Hermes cron scheduling producer; config, persistence, and approval-scope rules remain explicitly dark until Hermes exposes authoritative post-mutation outcomes.
- Added release-tag/package-version consistency validation and exercised clean-container Ubuntu DEB and tarball install/remove/purge lifecycle checks without service start. Runtime upgrade, restart-persistence, rollback, service, and API-health behavior remain unproven.

## 0.4.0 - 2026-07-24

- Added fail-closed operator doctor and private redaction-safe diagnostics bundles.
- Added deterministic canonical sequence correlation and eight AI-agent rule families.
- Aligned Hermes MCP/direct-IPv4 event emission with attack-gated sequence predicates.
- Restricted the passive-only response boundary to alert emission without approval, pause, or blocking.
- Persisted built-in sequence incidents from Hermes/OpenClaw spool ingestion before checkpoint advancement.
- Added clean-container package smoke checks and strict public release verification.
- Hardened security workflows, reviewed release notes, and immutable single-workflow publication.

## 0.3.0

- Added the passive Linux-first daemon, local API visibility, a read-only MCP handler/library baseline only (no transport, server, registration, or operator-runnable Hermes integration), packaging, and AI-agent adapter baseline.

## 0.2.0

- Added packaged Hermes Agent telemetry with bounded local logs and canonical JSONL spool output.
- Added bounded live spool ingestion with durable checkpointing and malformed-line accounting.
