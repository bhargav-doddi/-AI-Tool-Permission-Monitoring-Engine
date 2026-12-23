# Signed Audit Checkpoints and Archive Retention

## Design

The existing audit event chain remains SHA-256 hash-chained from its original genesis event. When expired archived rows are eligible for removal, the service creates an Ed25519-signed checkpoint containing the chain sequence, event head hash, UTC issue time, signing-key fingerprint, and digest of the preceding checkpoint. Each checkpoint is written as a numbered JSON record to a configured directory outside the project and database, then mirrored in `audit_checkpoints` in the same database transaction that removes the covered archive prefix.

The external record is written with exclusive file creation, flushed, and `fsync`ed (including the directory on POSIX); a cross-process file lock serializes ledger operations. Windows flushes the file but this implementation does not explicitly flush directory metadata, so sudden power-loss durability still depends on the filesystem. The signature covers canonical JSON of the payload. The checkpoint digest covers the canonical payload and signature. A later checkpoint links to the prior digest. Verification requires a complete, correctly ordered ledger, trusted key fingerprints, valid signatures, and an exact database mirror. Missing, altered, replayed, unknown, or mismatched records fail closed.

After prefix pruning, verification anchors the first retained audit event to the signed checkpoint immediately before it. If all event rows have been pruned, the latest checkpoint must match `AuditChainState`. New events continue from the latest retained event or, when none remain, from the latest verified checkpoint. The original signed checkpoint records are retained indefinitely by this implementation.

## Retention and deletion rules

- Active audit events strictly older than 90 days are moved transactionally to the immutable archive. Events on the cutoff remain active.
- An archived event becomes eligible for deletion only after its `archived_at` timestamp is strictly older than the configured archive-retention threshold. The production setting is bounded to 365–3650 days and defaults to 365 days.
- Deletion is limited to the oldest contiguous archive prefix. A recent or active record stops prefix selection; unrelated or later rows are never selected for deletion.
- Before cleanup, the service verifies the chain and reconciles any valid external checkpoint left behind by a prior database rollback. The boundary event must still exist and match the external checkpoint.
- A new signature is durably written before database deletion. The checkpoint mirror and deletion commit atomically. The service verifies the resulting chain before committing.
- If signing is not configured in development, old archive rows remain, and the run records `archive_pruning_skipped`. If a configured ledger, key, signature, mirror, database write, or post-delete verification fails, the transaction rolls back, cleanup records a failure code, and the operation fails closed.
- Downgrading the checkpoint migration is refused if checkpoint rows or any recorded archive deletions exist.

## Configuration

Production requires these settings:

| Setting | Purpose |
|---|---|
| `P072_AUDIT_CHECKPOINT_DIR` | Existing external ledger directory; not inside the application project |
| `P072_AUDIT_CHECKPOINT_PRIVATE_KEY_FILE` | Encrypted Ed25519 PKCS#8 private-key file outside the project |
| `P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD` | Secret used to unlock the private key; inject from a secret manager |
| `P072_AUDIT_CHECKPOINT_TRUSTED_KEYS_FILE` | Trusted Ed25519 public keyring |
| `P072_AUDIT_ARCHIVE_RETENTION_DAYS` | Archive duration, 365–3650 days; default 365 |

The public-keyring JSON shape is:

```json
{
  "keys": {
    "<sha256-of-raw-ed25519-public-key>": "<base64-encoded-PEM-public-key>"
  }
}
```

The active private key must match a key in the keyring. For rotation, add the new public key before switching the signer and retain all keys needed to verify older checkpoints. Restrict key, password, keyring, and ledger access using deployment-specific OS permissions; back up the ledger independently. Do not copy real keys or unlock passwords into source control or test fixtures.

## Failure handling and limitations

The external ledger is external to the database and application project but currently uses a local filesystem directory. It is not a remote WORM service or a separately administered timestamp authority. A privileged attacker able to replace both the database and ledger backups can still roll back both stores; independent off-host replication and operational monitoring are recommended before high-assurance production use. The signing key is unlocked in process memory for the API lifetime. Key revocation, hardware-backed signing, and an operator-facing checkpoint export/restore workflow are not implemented.

An external checkpoint may outlive a rolled-back database transaction. On the next cleanup, it is accepted only if its signature and ledger linkage verify and its sequence/head still matches a retained audit event; otherwise cleanup stops. The database mirror detects missing or replaced ledger records after a checkpoint has been committed. No checkpoint is synthesized to repair an invalid event chain.

## Evidence

Focused validation commands and exact outcomes are recorded in [`PHASE_3_SIGNED_AUDIT_CHECKPOINTS_REPORT.md`](../artifacts/phase3/PHASE_3_SIGNED_AUDIT_CHECKPOINTS_REPORT.md). Tests use generated keys and disposable SQLite databases under the test runner's temporary directory. They do not use the preserved project database or a PostgreSQL service.
