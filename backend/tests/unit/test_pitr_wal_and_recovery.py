"""Unit tests for Task 5D.12C PostgreSQL WAL verification, basebackup validation, and PITR prep."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

import pytest

from permission_monitor.storage.backup import (
    BackupTargetError,
    BackupVerificationError,
    encrypt_file_authenticated,
    generate_test_backup_keypair,
)
from permission_monitor.storage.pitr import (
    BackupConsistencyInfo,
    PitrError,
    PitrTargetError,
    PitrWalError,
    cleanup_disposable_docker_resources,
    prepare_pitr_recovery,
    validate_basebackup_consistency,
    validate_pitr_replication_url,
    validate_recovery_target,
    validate_recovery_target_timeline,
    verify_pitr_promoted_database,
    verify_wal_archive,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PITR_CLI = REPO_ROOT / "backend" / "scripts" / "backup_pitr.py"


def _write_dummy_ca(tmp_path: Path) -> Path:
    p = tmp_path / "ca.pem"
    p.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    return p


def _write_wal_file(archive_dir: Path, name: str, payload: bytes, *, write_sidecar: bool = True) -> Path:
    archive_dir.mkdir(parents=True, exist_ok=True)
    fpath = archive_dir / name
    fpath.write_bytes(payload)
    if write_sidecar:
        digest = hashlib.sha256(payload).hexdigest()
        (archive_dir / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
    return fpath


def _create_synthetic_basebackup(
    out_dir: Path,
    *,
    malicious_member: str | None = None,
    encrypt: bool = False,
    pg_conf_text: str = "listen_addresses = '*'\n",
    auto_conf_text: str | None = None,
    extra_members: list[tuple[tarfile.TarInfo, bytes | None]] | None = None,
    pg_manifest_doc: dict | None = None,
):
    bb_id = "bb-20261219T060000Z-1234abcd"
    bb_dir = out_dir / bb_id
    bb_dir.mkdir(parents=True)
    tar_path = bb_dir / "base.tar.gz"
    with tarfile.open(tar_path, mode="w:gz") as tf:
        pg_conf = pg_conf_text.encode("utf-8")
        info = tarfile.TarInfo("postgresql.conf")
        info.size = len(pg_conf)
        tf.addfile(info, io.BytesIO(pg_conf))
        if auto_conf_text is not None:
            ac_bytes = auto_conf_text.encode("utf-8")
            ac_info = tarfile.TarInfo("postgresql.auto.conf")
            ac_info.size = len(ac_bytes)
            tf.addfile(ac_info, io.BytesIO(ac_bytes))
        if extra_members:
            for member_info, member_payload in extra_members:
                if member_payload is None:
                    tf.addfile(member_info)
                else:
                    tf.addfile(member_info, io.BytesIO(member_payload))
        if malicious_member is not None:
            bad = tarfile.TarInfo(malicious_member)
            bad.size = 4
            tf.addfile(bad, io.BytesIO(b"evil"))

    pg_mf = bb_dir / "backup_manifest"
    manifest_payload = (
        pg_manifest_doc
        if pg_manifest_doc is not None
        else {
            "PostgreSQL-Backup-Manifest-Version": 2,
            "WAL-Ranges": [{"Timeline": 1, "Start-LSN": "0/400", "End-LSN": "0/400"}],
        }
    )
    pg_mf.write_text(json.dumps(manifest_payload) + "\n", encoding="utf-8")
    pg_mf_sha = hashlib.sha256(pg_mf.read_bytes()).hexdigest()

    kp = generate_test_backup_keypair() if encrypt else None
    enc_meta = None
    if encrypt and kp is not None:
        enc_path = bb_dir / f"{bb_id}.base.tar.gz.enc"
        csha, psha, csize, psize = encrypt_file_authenticated(
            tar_path,
            enc_path,
            public_key=kp.public_key,
            backup_id=bb_id,
            archive_format="pg_basebackup_targz",
        )
        tar_path.unlink()
        artifact_filename = enc_path.name
        enc_meta = {
            "algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
            "key_fingerprint": kp.key_fingerprint,
            "chunk_size": 1048576,
        }
    else:
        raw = tar_path.read_bytes()
        csha = psha = hashlib.sha256(raw).hexdigest()
        csize = psize = len(raw)
        artifact_filename = "base.tar.gz"

    manifest = {
        "version": 1,
        "basebackup_id": bb_id,
        "created_at_utc": "2026-12-19T06:00:00Z",
        "format": "pg_basebackup_targz",
        "wal_method": "none",
        "encrypted": encrypt,
        "encryption": enc_meta,
        "artifact_filename": artifact_filename,
        "pg_manifest_filename": "backup_manifest",
        "pg_manifest_sha256": pg_mf_sha,
        "ciphertext_size_bytes": csize,
        "ciphertext_sha256": csha,
        "plaintext_size_bytes": psize,
        "plaintext_sha256": psha,
        "database": {"dialect": "postgresql", "host": "postgres", "port": 5432, "user": "p072_pitr_repl"},
    }
    mf_path = bb_dir / f"{bb_id}.pitr.manifest.json"
    mf_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return mf_path, kp


def test_pitr_replication_url_enforces_least_privilege_host_and_verify_full(tmp_path: Path):
    ca_pem = _write_dummy_ca(tmp_path)
    valid = "postgresql+psycopg2://p072_pitr_repl:ReplSecret99@postgres:5432/postgres"
    parsed = validate_pitr_replication_url(
        valid,
        target_mode="container",
        container_host="postgres",
        container_port=5432,
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_pem,
    )
    assert parsed.username == "p072_pitr_repl"

    # Reject non-replication roles, wrong host/port, SQLite, query params, and weakened TLS
    for url, host, port, ssl_mode in [
        ("postgresql+psycopg2://p072_backup_ro:Pw@postgres:5432/postgres", "postgres", 5432, "verify-full"),
        ("postgresql+psycopg2://project072_app:Pw@postgres:5432/postgres", "postgres", 5432, "verify-full"),
        ("sqlite:///:memory:", "postgres", 5432, "verify-full"),
        ("postgresql+psycopg2://p072_pitr_repl:Pw@db.example.com:5432/postgres", "db.example.com", 5432, "verify-full"),
        ("postgresql+psycopg2://p072_pitr_repl:Pw@127.0.0.1:5432/postgres", "127.0.0.1", 5432, "verify-full"),
        ("postgresql+psycopg2://p072_pitr_repl:Pw@postgres:5433/postgres", "postgres", 5432, "verify-full"),
        ("postgresql+psycopg2://p072_pitr_repl:Pw@postgres:5432/postgres?sslmode=disable", "postgres", 5432, "verify-full"),
        (valid, "postgres", 5432, "require"),
        (valid, "postgres", 5432, "verify-ca"),
        (valid, "postgres", 5432, None),
    ]:
        with pytest.raises(PitrTargetError):
            validate_pitr_replication_url(
                url,
                target_mode="container",
                container_host=host,
                container_port=port,
                ssl_mode=ssl_mode,
                ssl_root_cert_file=ca_pem if ssl_mode else None,
            )


def test_wal_archive_verification_detects_corruption_gaps_and_missing_sidecars(tmp_path: Path):
    wal_dir = tmp_path / "wal"
    seg_bytes = b"W" * 1024  # small unit test size passed via expected_segment_size
    _write_wal_file(wal_dir, "000000010000000000000001", seg_bytes)
    _write_wal_file(wal_dir, "000000010000000000000002", seg_bytes)
    _write_wal_file(wal_dir, "000000010000000000000001.00000028.backup", b"START WAL LOCATION: 0/01000028\n")

    inv = verify_wal_archive(wal_dir, expected_segment_size=1024)
    assert inv.segment_count == 2
    assert inv.backup_history_count == 1
    assert inv.earliest_segment == "000000010000000000000001"
    assert inv.latest_segment == "000000010000000000000002"
    assert inv.contiguous is True

    # Corrupt segment triggers checksum mismatch
    (wal_dir / "000000010000000000000002").write_bytes(b"X" * 1024)
    with pytest.raises(PitrWalError, match="checksum mismatch"):
        verify_wal_archive(wal_dir, expected_segment_size=1024)

    # Fix segment 2 checksum, remove segment 2 and add segment 3 -> missing WAL gap detected
    (wal_dir / "000000010000000000000002").unlink()
    (wal_dir / "000000010000000000000002.sha256").unlink()
    _write_wal_file(wal_dir, "000000010000000000000003", seg_bytes)
    with pytest.raises(PitrWalError, match="gap detected"):
        verify_wal_archive(wal_dir, expected_segment_size=1024)

    # Missing sidecar fails when require_checksums=True
    (wal_dir / "000000010000000000000003.sha256").unlink()
    with pytest.raises(PitrWalError, match="Missing required SHA-256"):
        verify_wal_archive(wal_dir, expected_segment_size=1024, require_checksums=True)

    # Stray unexpected file fails
    _write_wal_file(wal_dir, "000000010000000000000003", seg_bytes)
    _write_wal_file(wal_dir, "000000010000000000000002", seg_bytes)
    (wal_dir / "unexpected.tmp").write_text("stray", encoding="utf-8")
    with pytest.raises(PitrWalError, match="Unexpected or partial"):
        verify_wal_archive(wal_dir, expected_segment_size=1024)


def test_validate_recovery_target_and_prepare_pitr_recovery(tmp_path: Path):
    t_key, t_val = validate_recovery_target(recovery_target_time="2026-12-19T06:00:00Z")
    assert t_key == "recovery_target_time"
    assert t_val.endswith("+00")

    l_key, l_val = validate_recovery_target(recovery_target_lsn="0/1a00060")
    assert l_key == "recovery_target_lsn"
    assert l_val == "0/1A00060"

    for bad_kwargs in [
        {},
        {"recovery_target_time": "2026-12-19T06:00:00Z", "recovery_target_lsn": "0/1A00060"},
        {"recovery_target_time": "2026-12-19 06:00:00"},  # missing timezone
        {"recovery_target_time": "2026-12-19T06:00:00Z'; DROP TABLE users;--"},
        {"recovery_target_lsn": "not-an-lsn"},
        {"recovery_target_lsn": "0/0"},
        {"recovery_target_lsn": "00000000/00000000"},
    ]:
        with pytest.raises(PitrTargetError):
            validate_recovery_target(**bad_kwargs)

    # Encrypted basebackup + WAL prep (small deterministic 1024-byte WAL segment)
    mf_path, kp = _create_synthetic_basebackup(tmp_path / "bb", encrypt=True)
    wal_dir = tmp_path / "wal"
    _write_wal_file(wal_dir, "000000010000000000000001", b"W" * 1024)

    rec_dir = tmp_path / "recovered_pgdata"
    prep = prepare_pitr_recovery(
        basebackup_manifest_path=mf_path,
        wal_archive_dir=wal_dir,
        recovery_data_dir=rec_dir,
        recovery_target_time="2026-12-19T06:01:00Z",
        private_key=kp.private_key,
        container_wal_archive_mount=Path("/var/lib/project072/wal_archive"),
        expected_wal_segment_size=1024,
    )
    assert prep.signal_file.is_file()
    conf_text = prep.config_file.read_text(encoding="utf-8")
    auto_conf_text = (rec_dir / "postgresql.auto.conf").read_text(encoding="utf-8")
    for cfg in (conf_text, auto_conf_text):
        assert "archive_mode = off" in cfg
        assert "recovery_target_time = '2026-12-19 06:01:00.000000+00'" in cfg
        assert "recovery_target_action = 'promote'" in cfg
        assert "recovery_target_timeline = '1'" in cfg
    # Ensure restore_command literal has no nested single quotes breaking postgresql.conf
    for line in conf_text.splitlines():
        if line.startswith("restore_command = '"):
            inner = line[len("restore_command = '") : -1]
            assert "'" not in inner

    # Refuses non-empty directory
    with pytest.raises(PitrTargetError, match="non-empty"):
        prepare_pitr_recovery(
            basebackup_manifest_path=mf_path,
            wal_archive_dir=wal_dir,
            recovery_data_dir=rec_dir,
            recovery_target_time="2026-12-19T06:01:00Z",
            private_key=kp.private_key,
            expected_wal_segment_size=1024,
        )

    # Rejects malicious tar path traversal inside basebackup
    bad_mf, _ = _create_synthetic_basebackup(tmp_path / "bad_bb", malicious_member="../../evil", encrypt=False)
    with pytest.raises(PitrError, match="Unsafe archive member"):
        prepare_pitr_recovery(
            basebackup_manifest_path=bad_mf,
            wal_archive_dir=wal_dir,
            recovery_data_dir=tmp_path / "bad_rec_dir",
            recovery_target_lsn="0/480",
            expected_wal_segment_size=1024,
        )


def test_backup_pitr_cli_reports_scrubbed_failure_status(tmp_path: Path):
    status_file = tmp_path / "status" / "pitr-status.json"
    env = os.environ.copy()
    env.pop("P072_PITR_DATABASE_URL", None)
    env["P072_PITR_DATABASE_URL_FILE"] = str(tmp_path / "missing-pitr-url")

    proc = subprocess.run(
        [
            sys.executable,
            str(PITR_CLI),
            "basebackup",
            "--output-dir",
            str(tmp_path / "out"),
            "--target-mode",
            "container",
            "--status-json-out",
            str(status_file),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "PITR_ERROR:" in proc.stderr
    doc = json.loads(status_file.read_text(encoding="utf-8"))
    assert doc["operation"] == "pitr_basebackup"
    assert doc["status"] == "failed"
    assert doc["error_type"] == "BackupTargetError"


def test_pitr_recovery_config_precedence_and_signal_conflicts(tmp_path: Path):
    wal_dir = tmp_path / "wal"
    _write_wal_file(wal_dir, "000000010000000000000001", b"W" * 1024)

    # Reject pre-existing standby.signal in tarball
    standby_sig = tarfile.TarInfo("standby.signal")
    standby_sig.size = 0
    bad_sig_mf, _ = _create_synthetic_basebackup(
        tmp_path / "bb_sig",
        extra_members=[(standby_sig, b"")],
    )
    with pytest.raises(PitrTargetError, match="conflicting recovery state"):
        prepare_pitr_recovery(
            basebackup_manifest_path=bad_sig_mf,
            wal_archive_dir=wal_dir,
            recovery_data_dir=tmp_path / "rec_sig",
            recovery_target_time="2026-12-19T06:01:00Z",
            expected_wal_segment_size=1024,
        )

    # Reject conflicting ALTER SYSTEM directives in postgresql.auto.conf
    bad_ac_mf, _ = _create_synthetic_basebackup(
        tmp_path / "bb_ac",
        auto_conf_text="recovery_target_time = '2026-01-01 00:00:00+00'\n",
    )
    with pytest.raises(PitrTargetError, match="postgresql.auto.conf line 1 contains conflicting"):
        prepare_pitr_recovery(
            basebackup_manifest_path=bad_ac_mf,
            wal_archive_dir=wal_dir,
            recovery_data_dir=tmp_path / "rec_ac",
            recovery_target_time="2026-12-19T06:01:00Z",
            expected_wal_segment_size=1024,
        )

    # Non-conflicting postgresql.auto.conf settings are preserved and PITR block takes precedence
    ok_ac_mf, _ = _create_synthetic_basebackup(
        tmp_path / "bb_ok_ac",
        pg_conf_text="listen_addresses = '*'\narchive_mode = on\n",
        auto_conf_text="work_mem = '64MB'\n",
    )
    rec_ok = tmp_path / "rec_ok_ac"
    prepare_pitr_recovery(
        basebackup_manifest_path=ok_ac_mf,
        wal_archive_dir=wal_dir,
        recovery_data_dir=rec_ok,
        recovery_target_time="2026-12-19T06:01:00Z",
        expected_wal_segment_size=1024,
    )
    auto_text = (rec_ok / "postgresql.auto.conf").read_text(encoding="utf-8")
    assert "work_mem = '64MB'" in auto_text
    assert "archive_mode = off" in auto_text
    assert "recovery_target_time = '2026-12-19 06:01:00.000000+00'" in auto_text


def test_pitr_basebackup_consistency_history_and_target_bounds(tmp_path: Path):
    wal_dir = tmp_path / "wal"
    _write_wal_file(wal_dir, "000000010000000000000001", b"W" * 1024)
    _write_wal_file(wal_dir, "000000010000000000000002", b"W" * 1024)
    _write_wal_file(
        wal_dir,
        "000000010000000000000001.00000400.backup",
        (
            "START WAL LOCATION: 0/400 (file 000000010000000000000001)\n"
            "STOP WAL LOCATION: 0/800 (file 000000010000000000000002)\n"
            "STOP TIME: 2026-12-19 06:00:30 UTC\n"
            "LABEL: bb-20261219T060000Z-1234abcd\n"
        ).encode("utf-8"),
    )

    mf_path, _ = _create_synthetic_basebackup(
        tmp_path / "bb_consistent",
        pg_manifest_doc={
            "PostgreSQL-Backup-Manifest-Version": 2,
            "WAL-Ranges": [{"Timeline": 1, "Start-LSN": "0/400", "End-LSN": "0/800"}],
        },
    )
    info = validate_basebackup_consistency(
        mf_path.parent / "backup_manifest",
        basebackup_id="bb-20261219T060000Z-1234abcd",
        wal_archive_dir=wal_dir,
        expected_segment_size=1024,
    )
    assert isinstance(info, BackupConsistencyInfo)
    assert info.timeline == 1
    assert info.start_segment == "000000010000000000000001"
    assert info.end_segment == "000000010000000000000002"
    assert info.stop_time_utc is not None

    # Reject recovery_target_lsn earlier than consistency boundary (0/800)
    with pytest.raises(PitrTargetError, match="precedes basebackup consistency point"):
        prepare_pitr_recovery(
            basebackup_manifest_path=mf_path,
            wal_archive_dir=wal_dir,
            recovery_data_dir=tmp_path / "rec_early_lsn",
            recovery_target_lsn="0/500",
            expected_wal_segment_size=1024,
        )

    # Reject recovery_target_time earlier than .backup STOP TIME (06:00:30Z)
    with pytest.raises(PitrTargetError, match="precedes the basebackup valid consistency boundary"):
        prepare_pitr_recovery(
            basebackup_manifest_path=mf_path,
            wal_archive_dir=wal_dir,
            recovery_data_dir=tmp_path / "rec_early_time",
            recovery_target_time="2026-12-19T06:00:15Z",
            expected_wal_segment_size=1024,
        )

    # Reject missing WAL segment required beyond end_segment for recovery_target_lsn (0/C50 -> seg 3)
    with pytest.raises(PitrWalError, match="missing required recovery segment index 0x3"):
        prepare_pitr_recovery(
            basebackup_manifest_path=mf_path,
            wal_archive_dir=wal_dir,
            recovery_data_dir=tmp_path / "rec_missing_wal",
            recovery_target_lsn="0/C50",
            expected_wal_segment_size=1024,
        )

    # Reject missing WAL-Ranges in backup_manifest
    bad_mf, _ = _create_synthetic_basebackup(
        tmp_path / "bb_no_ranges",
        pg_manifest_doc={"PostgreSQL-Backup-Manifest-Version": 1},
    )
    with pytest.raises(BackupVerificationError, match="missing non-empty WAL-Ranges"):
        prepare_pitr_recovery(
            basebackup_manifest_path=bad_mf,
            wal_archive_dir=wal_dir,
            recovery_data_dir=tmp_path / "rec_no_ranges",
            recovery_target_time="2026-12-19T06:01:00Z",
            expected_wal_segment_size=1024,
        )


def test_pitr_timeline_and_wal_min_end_segment_validation(tmp_path: Path):
    assert validate_recovery_target_timeline(None, available_timelines=(1,), basebackup_timeline=1) == "1"
    assert validate_recovery_target_timeline(None) == "current"
    assert validate_recovery_target_timeline("1", available_timelines=(1, 2)) == "1"
    assert validate_recovery_target_timeline("latest", available_timelines=(1, 2)) == "latest"

    for bad_tl in ("latest", "0", "-1", "bad;drop", "3", True):
        kwargs = {"available_timelines": (1,)} if bad_tl != "latest" else {"available_timelines": ()}
        with pytest.raises(PitrTargetError):
            validate_recovery_target_timeline(bad_tl, **kwargs)  # type: ignore[arg-type]

    wal_dir = tmp_path / "wal"
    _write_wal_file(wal_dir, "000000010000000000000001", b"W" * 1024)
    _write_wal_file(wal_dir, "000000010000000000000002", b"W" * 1024)

    with pytest.raises(PitrWalError, match="min_end_segment must be a valid 24-hex WAL filename"):
        verify_wal_archive(wal_dir, min_end_segment="not-hex", expected_segment_size=1024)
    with pytest.raises(PitrWalError, match="must belong to the same timeline and not precede min_start_segment"):
        verify_wal_archive(
            wal_dir,
            min_start_segment="000000010000000000000001",
            min_end_segment="000000020000000000000002",
            expected_segment_size=1024,
        )
    with pytest.raises(PitrWalError, match="must belong to the same timeline and not precede min_start_segment"):
        verify_wal_archive(
            wal_dir,
            min_start_segment="000000010000000000000002",
            min_end_segment="000000010000000000000001",
            expected_segment_size=1024,
        )
    with pytest.raises(PitrWalError, match="missing required recovery segment"):
        verify_wal_archive(
            wal_dir,
            min_end_segment="000000010000000000000003",
            expected_segment_size=1024,
        )


def test_pitr_tar_extraction_rejects_symlinks_hardlinks_and_backslash_traversal(tmp_path: Path):
    wal_dir = tmp_path / "wal"
    _write_wal_file(wal_dir, "000000010000000000000001", b"W" * 1024)

    # 1. Intermediate directory symlink traversal
    sym_dir = tarfile.TarInfo("sub")
    sym_dir.type = tarfile.SYMTYPE
    sym_dir.linkname = "."
    nested_file = tarfile.TarInfo("sub/inside.txt")
    nested_file.size = 4

    # 2. Chained symlink traversal
    sym_a = tarfile.TarInfo("link_a")
    sym_a.type = tarfile.SYMTYPE
    sym_a.linkname = "postgresql.conf"
    sym_b = tarfile.TarInfo("link_b")
    sym_b.type = tarfile.SYMTYPE
    sym_b.linkname = "link_a"

    # 3. Hardlink to symlink
    hl_sym = tarfile.TarInfo("hl_to_sym")
    hl_sym.type = tarfile.LNKTYPE
    hl_sym.linkname = "link_a"

    # 4. Backslash member name
    win_bad = tarfile.TarInfo("sub\\evil.txt")
    win_bad.size = 4

    # 5. FIFO special file
    fifo = tarfile.TarInfo("bad_fifo")
    fifo.type = tarfile.FIFOTYPE

    cases: list[tuple[str, list[tuple[tarfile.TarInfo, bytes | None]]]] = [
        ("intermediate", [(sym_dir, None), (nested_file, b"abcd")]),
        ("chained", [(sym_a, None), (sym_b, None)]),
        ("hardlink_sym", [(sym_a, None), (hl_sym, None)]),
        ("backslash", [(win_bad, b"abcd")]),
        ("fifo", [(fifo, None)]),
    ]
    for label, members in cases:
        mf_path, _ = _create_synthetic_basebackup(
            tmp_path / f"bb_{label}",
            extra_members=members,
        )
        with pytest.raises(PitrError):
            prepare_pitr_recovery(
                basebackup_manifest_path=mf_path,
                wal_archive_dir=wal_dir,
                recovery_data_dir=tmp_path / f"rec_{label}",
                recovery_target_time="2026-12-19T06:01:00Z",
                expected_wal_segment_size=1024,
            )


def test_verify_pitr_promoted_database_validates_url_before_connecting(monkeypatch, tmp_path: Path):
    from permission_monitor.storage import pitr as pitr_mod

    engine_calls: list[str] = []

    def fail_if_called(url: str, **_kwargs):
        engine_calls.append(url)
        raise AssertionError("make_engine must NOT be called before restore URL validation")

    monkeypatch.setattr(pitr_mod, "make_engine", fail_if_called)

    # Live project072 database URL must fail BEFORE any SQLAlchemy engine is created
    with pytest.raises(BackupTargetError):
        verify_pitr_promoted_database(
            database_url="postgresql+psycopg2://project072_app:pw@127.0.0.1:55432/project072",
            target_mode="disposable",
        )
    assert engine_calls == []

    # Valid disposable PITR DB connects only after URL validation passes, then delegates with checkpoint_store
    class _ScalarRes:
        def __init__(self, val):
            self._val = val

        def scalar_one(self):
            return self._val

    class _FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, stmt):
            sql_text = str(stmt)
            if "pg_is_in_recovery" in sql_text:
                return _ScalarRes(False)
            return _ScalarRes("0/1A00060")

    class _FakeEngine:
        def connect(self):
            return _FakeConn()

        def dispose(self):
            return None

    captured: dict[str, object] = {}

    def fake_make_engine(url: str, **_kwargs):
        captured["engine_url"] = url
        return _FakeEngine()

    def fake_verify_restored(**kwargs):
        captured["checkpoint_store"] = kwargs.get("checkpoint_store")
        return ("e4a7c9b12d05", True, {"audit_records": 3}, True, "ok")

    sentinel_store = object()
    monkeypatch.setattr(pitr_mod, "make_engine", fake_make_engine)
    monkeypatch.setattr(pitr_mod, "verify_restored_database", fake_verify_restored)

    ca_pem = _write_dummy_ca(tmp_path)
    rev, ok, counts, audit_ok, audit_msg, lsn = verify_pitr_promoted_database(
        database_url="postgresql+psycopg2://p072_backup_ro:pw@postgres:5432/p072_migration_tmp_01",
        target_mode="container",
        container_host="postgres",
        container_port=5432,
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_pem,
        checkpoint_store=sentinel_store,
    )
    assert rev == "e4a7c9b12d05"
    assert ok is True
    assert counts == {"audit_records": 3}
    assert audit_ok is True
    assert audit_msg == "ok"
    assert lsn == "0/1A00060"
    assert captured["checkpoint_store"] is sentinel_store


def test_backup_pitr_verify_recovered_cli_requires_complete_checkpoint_args_and_password(tmp_path: Path):
    # Partial checkpoint options fail cleanly at argparse validation
    proc_partial = subprocess.run(
        [
            sys.executable,
            str(PITR_CLI),
            "verify-recovered",
            "--ledger-dir",
            str(tmp_path / "ledger"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_partial.returncode == 1
    assert "must either all be provided together" in proc_partial.stderr or "requires --ledger-dir" in proc_partial.stderr

    # Complete checkpoint options without password fail cleanly without leaking secrets
    status_file = tmp_path / "status" / "verify-status.json"
    env = os.environ.copy()
    env.pop("P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD", None)
    env.pop("P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD_FILE", None)
    env["P072_RESTORE_DATABASE_URL"] = "postgresql+psycopg2://p072_backup_ro:SecretPass@postgres:5432/p072_pitr_tmp_01"

    proc_no_pw = subprocess.run(
        [
            sys.executable,
            str(PITR_CLI),
            "verify-recovered",
            "--target-mode",
            "container",
            "--container-host",
            "postgres",
            "--container-port",
            "5432",
            "--ledger-dir",
            str(tmp_path / "ledger"),
            "--checkpoint-signing-key-file",
            str(tmp_path / "ed25519.pem"),
            "--checkpoint-trusted-keys-file",
            str(tmp_path / "trusted.json"),
            "--status-json-out",
            str(status_file),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_no_pw.returncode == 1
    assert "SecretPass" not in proc_no_pw.stderr
    assert "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD" in proc_no_pw.stderr
    doc = json.loads(status_file.read_text(encoding="utf-8"))
    assert doc["operation"] == "pitr_verify-recovered"
    assert doc["status"] == "failed"
    assert "SecretPass" not in json.dumps(doc)


def test_cleanup_disposable_docker_resources_uses_rm_fv_and_protects_live_resources():
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str]):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="ok", stderr="")

    res = cleanup_disposable_docker_resources(
        containers=("p072_5d12c_pg_src_abc123", "p072_5d12c_pg_t1_abc123", "p072_5d12c_pg_lsn_abc123"),
        named_volumes=("p072_5d12c_walvol_abc123", "p072_5d12c_stagevol_abc123"),
        networks=("p072_5d12c_net_abc123",),
        docker_executable="docker",
        runner=fake_runner,
    )
    assert res == {
        "containers": ["p072_5d12c_pg_src_abc123", "p072_5d12c_pg_t1_abc123", "p072_5d12c_pg_lsn_abc123"],
        "volumes": ["p072_5d12c_walvol_abc123", "p072_5d12c_stagevol_abc123"],
        "networks": ["p072_5d12c_net_abc123"],
    }
    assert calls == [
        ["docker", "rm", "-fv", "p072_5d12c_pg_src_abc123"],
        ["docker", "rm", "-fv", "p072_5d12c_pg_t1_abc123"],
        ["docker", "rm", "-fv", "p072_5d12c_pg_lsn_abc123"],
        ["docker", "volume", "rm", "p072_5d12c_walvol_abc123"],
        ["docker", "volume", "rm", "p072_5d12c_stagevol_abc123"],
        ["docker", "network", "rm", "p072_5d12c_net_abc123"],
    ]
    assert all("prune" not in part for cmd in calls for part in cmd)

    # Reject live or unrelated project resources BEFORE issuing any Docker command
    before = len(calls)
    for unsafe_kwargs in [
        {"containers": ("project072_postgres",)},
        {"containers": ("etasp_postgres",)},
        {"containers": ("django_backend",)},
        {"named_volumes": ("project072_pgdata",)},
        {"named_volumes": ("xoticbackend_postgres_data",)},
        {"networks": ("bridge",)},
    ]:
        with pytest.raises(PitrTargetError, match="Refusing|must start with 'p072_5d12'"):
            cleanup_disposable_docker_resources(runner=fake_runner, **unsafe_kwargs)  # type: ignore[arg-type]
    assert len(calls) == before
