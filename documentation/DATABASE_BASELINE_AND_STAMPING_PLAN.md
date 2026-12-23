# Database Baseline and Stamping Plan

## Current state

The preserved database is `backend/data/project072.db`. Its verified state is a legacy 12-table SQLite schema with zero rows and no `alembic_version` table. Its recorded SHA-256 is `39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc`. Phase 3.2 rechecked it read-only and observed the same hash, 163,840-byte size, `PRAGMA integrity_check = ok`, zero foreign-key violations, and no SQLite sidecars.

An unstamped database has no Alembic revision marker recording which revision produced its schema. The file may have been created by the application's schema initializer rather than Alembic. A matching table count alone does not establish that columns, constraints, indexes, foreign keys, defaults, or data all match the baseline revision.

## Why `upgrade head` is unsafe before reconciliation

The baseline revision `d6e7d7d679ef` creates the legacy tables. Alembic sees an absent version table as an unversioned database; running `upgrade head` can therefore try to create tables that already exist and fail partway through, or leave a partially upgraded schema. The authentication revision `0f0c26923a4e` is additive, but it must not be applied until the database has a known, reviewed starting revision.

## Proposed controlled procedure (not authorized or executed)

1. Obtain explicit operator approval for a named migration window and target database. Do not use this plan as permission to touch the preserved database.
2. Quiesce application writers and record the exact database path, file size, modification time, SHA-256, and SQLite integrity/foreign-key results.
3. Create a byte-preserving backup using an SQLite-consistent backup method. Verify the backup opens read-only, passes integrity and foreign-key checks, and has expected schema and row counts. Retain the original and backup unchanged.
4. On a separate disposable copy, compare every baseline object against revision `d6e7d7d679ef`: tables, columns and types, nullability, defaults, primary/foreign keys, unique constraints, indexes, and relevant triggers. Compare representative records and relationships. Resolve every difference before proceeding.
5. Rehearse the proposed stamp and subsequent upgrade on a separate disposable copy. Verify the revision recorded, schema at head, data/IDs/relationships, application behavior, and rollback/restore procedure. A successful rehearsal does not authorize the original operation.
6. Prepare a written change plan naming the exact database, expected baseline revision, exact commands, pre/post checks, recovery owner, backup path, and stop conditions. Review it independently.
7. Only after separate explicit approval, stamp the verified database at `d6e7d7d679ef`; stamping changes Alembic metadata and is therefore a write. Immediately verify the revision and reconcile the schema again.
8. Apply the approved additive migration in a separately authorized step, then verify the resulting revision, schema, integrity, foreign keys, data preservation, and application behavior. Preserve logs and backup until acceptance.

If any schema difference is found, the database is not stamped. Stop and design a reviewed reconciliation migration or recovery procedure; do not edit the baseline revision to make it appear to match.

## Required safeguards

- Never reset, recreate, delete, or overwrite the preserved database.
- Never run Alembic against it during planning or disposable testing.
- Never infer a revision from table count alone.
- Keep backups and evidence until the change is accepted and the recovery window ends.
- Treat stamp, upgrade, downgrade, and restore as separate operations requiring explicit approval.

## Current decision

The preserved database remains unstamped. No stamp, migration, or write was performed during Phase 3.2. This document is planning guidance only.
