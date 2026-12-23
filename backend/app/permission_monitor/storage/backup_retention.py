"""Automated GFS backup retention evaluation and guarded expiration execution."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric import x25519

from ..audit.ledger_backup import verify_ledger_backup
from .backup import BackupError, _is_strict_int, verify_backup
from .backup_monitoring import (
    BackupMonitoringStore,
    acquire_backup_operation_lock,
    parse_utc_iso,
    resolve_contained_path,
    sanitize_monitoring_text,
    utc_now_iso,
    validate_safe_directory,
)
from .backup_orchestrator import (
    BackupStagingStore,
    OffHostBackupTarget,
    verify_coordinated_backup,
)
from .pitr import validate_basebackup_consistency, verify_basebackup, verify_wal_archive


class BackupRetentionError(BackupError):
    """Raised when backup retention inspection, validation, or execution fails safely."""


class BackupRetentionApprovalError(BackupRetentionError):
    """Raised when destructive retention is attempted without explicit approval."""


@dataclass(frozen=True)
class GfsRetentionPolicy:
    daily_keep_days: int = 30
    weekly_keep_weeks: int = 12
    monthly_keep_months: int = 12
    ledger_keep_days: int = 365
    min_keep_sets: int = 1
    protect_latest_verified: bool = True

    def __post_init__(self) -> None:
        for field_name in (
            "daily_keep_days",
            "weekly_keep_weeks",
            "monthly_keep_months",
            "ledger_keep_days",
        ):
            val = getattr(self, field_name)
            if not _is_strict_int(val) or val < 0:
                raise ValueError(f"{field_name} must be a non-negative integer")
        if not _is_strict_int(self.min_keep_sets) or self.min_keep_sets < 1:
            raise ValueError("min_keep_sets must be >= 1")


@dataclass(frozen=True)
class RetentionArtifactRecord:
    kind: str  # "coordinated" | "postgres" | "ledger" | "basebackup"
    artifact_id: str
    created_at_utc: str
    manifest_path: Path
    delete_paths: tuple[Path, ...]
    verified: bool
    error: str | None = None
    linked_ledger_manifest: Path | None = None
    linked_postgres_manifest: Path | None = None
    pitr_start_segment: str | None = None
    pitr_end_segment: str | None = None
    pitr_timeline: int | None = None


@dataclass(frozen=True)
class RetentionPlanItem:
    kind: str
    artifact_id: str
    created_at_utc: str
    action: str  # "retain" | "eligible_for_archive_expiry" | "hold_unverified" | "retain_worm_immutable"
    tier: str | None
    reason: str
    known_good_protected: bool = False
    pitr_dependency_protected: bool = False
    ledger_protected: bool = False
    worm_protected: bool = False
    delete_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "artifact_id": self.artifact_id,
            "created_at_utc": self.created_at_utc,
            "action": self.action,
            "tier": self.tier,
            "reason": self.reason,
            "known_good_protected": self.known_good_protected,
            "pitr_dependency_protected": self.pitr_dependency_protected,
            "ledger_protected": self.ledger_protected,
            "worm_protected": self.worm_protected,
            "delete_paths": list(self.delete_paths),
        }


@dataclass(frozen=True)
class RetentionExecutionResult:
    evaluated_at_utc: str
    dry_run: bool
    approved: bool
    items: tuple[RetentionPlanItem, ...]
    retained_count: int
    eligible_expiry_count: int
    expired_count: int
    held_unverified_count: int
    pitr_protected_count: int
    worm_protected_count: int
    deleted_paths: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluated_at_utc": self.evaluated_at_utc,
            "dry_run": self.dry_run,
            "approved": self.approved,
            "retained_count": self.retained_count,
            "eligible_expiry_count": self.eligible_expiry_count,
            "expired_count": self.expired_count,
            "held_unverified_count": self.held_unverified_count,
            "pitr_protected_count": self.pitr_protected_count,
            "worm_protected_count": self.worm_protected_count,
            "deleted_paths": list(self.deleted_paths),
            "items": [item.to_dict() for item in self.items],
        }


def _safe_load_json(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise BackupRetentionError(f"Manifest path is missing or symbolic link: {path.name}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise BackupRetentionError(f"Manifest JSON must be an object: {path.name}")
    return doc


def _collect_coordinated_records(
    staging_store: BackupStagingStore,
    *,
    staging_root: Path,
    postgres_private_key: x25519.X25519PrivateKey | None,
    ledger_private_key: x25519.X25519PrivateKey | None,
) -> tuple[list[RetentionArtifactRecord], set[Path]]:
    coord_dir = validate_safe_directory(staging_store.coordination_dir(), label="coordination directory")
    pg_dir = validate_safe_directory(staging_store.postgres_dir(), label="postgres staging directory")
    ledger_dir = validate_safe_directory(staging_store.ledger_dir(), label="ledger staging directory")

    records: list[RetentionArtifactRecord] = []
    linked_manifests: set[Path] = set()

    for mf_path in sorted(coord_dir.glob("*.coord.json")):
        raw_id = mf_path.name[: -len(".coord.json")]
        created_at = "1970-01-01T00:00:00Z"
        linked_pg: Path | None = None
        linked_ledger: Path | None = None
        delete_list: list[Path] = []
        try:
            contained_mf = resolve_contained_path(staging_root, mf_path, label="coordination manifest")
            delete_list.append(contained_mf)
            doc = _safe_load_json(contained_mf)
            created_at = str(doc.get("created_at_utc") or created_at)
            pg_mf_name = str(doc.get("postgres", {}).get("manifest_filename", ""))
            lg_mf_name = str(doc.get("ledger", {}).get("manifest_filename", ""))
            if pg_mf_name:
                linked_pg = resolve_contained_path(pg_dir, pg_dir / pg_mf_name, label="linked postgres manifest")
                linked_manifests.add(linked_pg)
            if lg_mf_name:
                linked_ledger = resolve_contained_path(ledger_dir, ledger_dir / lg_mf_name, label="linked ledger manifest")
                linked_manifests.add(linked_ledger)

            ver = verify_coordinated_backup(
                coordination_manifest_path=contained_mf,
                postgres_dir=pg_dir,
                ledger_dir=ledger_dir,
                postgres_private_key=postgres_private_key,
                ledger_private_key=ledger_private_key,
            )
            pg_doc = _safe_load_json(linked_pg) if linked_pg else {}
            pg_art = resolve_contained_path(
                pg_dir, pg_dir / str(pg_doc["artifact_filename"]), label="linked postgres artifact"
            )
            delete_list.extend([linked_pg, pg_art])  # type: ignore[list-item]
            records.append(
                RetentionArtifactRecord(
                    kind="coordinated",
                    artifact_id=ver.coordination_id,
                    created_at_utc=ver.created_at_utc,
                    manifest_path=contained_mf,
                    delete_paths=tuple(p for p in delete_list if p is not None),
                    verified=True,
                    linked_ledger_manifest=linked_ledger,
                    linked_postgres_manifest=linked_pg,
                )
            )
        except Exception as exc:
            records.append(
                RetentionArtifactRecord(
                    kind="coordinated",
                    artifact_id=raw_id,
                    created_at_utc=created_at,
                    manifest_path=mf_path,
                    delete_paths=tuple(delete_list),
                    verified=False,
                    error=sanitize_monitoring_text(str(exc)),
                    linked_ledger_manifest=linked_ledger,
                    linked_postgres_manifest=linked_pg,
                )
            )
    return records, linked_manifests


def _collect_standalone_pg_records(
    staging_store: BackupStagingStore,
    *,
    staging_root: Path,
    exclude_manifests: set[Path],
    postgres_private_key: x25519.X25519PrivateKey | None,
) -> list[RetentionArtifactRecord]:
    pg_dir = validate_safe_directory(staging_store.postgres_dir(), label="postgres staging directory")
    records: list[RetentionArtifactRecord] = []

    for mf_path in sorted(pg_dir.glob("*.manifest.json")):
        raw_id = mf_path.name[: -len(".manifest.json")]
        created_at = "1970-01-01T00:00:00Z"
        delete_list: list[Path] = []
        try:
            contained_mf = resolve_contained_path(staging_root, mf_path, label="postgres manifest")
            if contained_mf in exclude_manifests:
                continue
            delete_list.append(contained_mf)
            doc = _safe_load_json(contained_mf)
            created_at = str(doc.get("created_at_utc") or created_at)
            art_name = str(doc.get("artifact_filename", ""))
            if art_name:
                art_path = resolve_contained_path(pg_dir, pg_dir / art_name, label="postgres artifact")
                delete_list.append(art_path)
            ver = verify_backup(contained_mf, private_key=postgres_private_key)
            records.append(
                RetentionArtifactRecord(
                    kind="postgres",
                    artifact_id=ver.backup_id,
                    created_at_utc=created_at,
                    manifest_path=contained_mf,
                    delete_paths=tuple(delete_list),
                    verified=True,
                )
            )
        except Exception as exc:
            records.append(
                RetentionArtifactRecord(
                    kind="postgres",
                    artifact_id=raw_id,
                    created_at_utc=created_at,
                    manifest_path=mf_path,
                    delete_paths=tuple(delete_list),
                    verified=False,
                    error=sanitize_monitoring_text(str(exc)),
                )
            )
    return records


def _collect_ledger_records(
    staging_store: BackupStagingStore,
    *,
    staging_root: Path,
    ledger_private_key: x25519.X25519PrivateKey | None,
) -> list[RetentionArtifactRecord]:
    ledger_dir = validate_safe_directory(staging_store.ledger_dir(), label="ledger staging directory")
    records: list[RetentionArtifactRecord] = []

    for mf_path in sorted(ledger_dir.glob("*.manifest.json")):
        raw_id = mf_path.name[: -len(".manifest.json")]
        created_at = "1970-01-01T00:00:00Z"
        delete_list: list[Path] = []
        try:
            contained_mf = resolve_contained_path(staging_root, mf_path, label="ledger manifest")
            delete_list.append(contained_mf)
            doc = _safe_load_json(contained_mf)
            created_at = str(doc.get("created_at_utc") or created_at)
            art_name = str(doc.get("artifact_filename", ""))
            if art_name:
                art_path = resolve_contained_path(ledger_dir, ledger_dir / art_name, label="ledger artifact")
                delete_list.append(art_path)
            ver = verify_ledger_backup(contained_mf, private_key=ledger_private_key)
            records.append(
                RetentionArtifactRecord(
                    kind="ledger",
                    artifact_id=ver.backup_id,
                    created_at_utc=created_at,
                    manifest_path=contained_mf,
                    delete_paths=tuple(delete_list),
                    verified=True,
                )
            )
        except Exception as exc:
            records.append(
                RetentionArtifactRecord(
                    kind="ledger",
                    artifact_id=raw_id,
                    created_at_utc=created_at,
                    manifest_path=mf_path,
                    delete_paths=tuple(delete_list),
                    verified=False,
                    error=sanitize_monitoring_text(str(exc)),
                )
            )
    return records


def _collect_basebackup_records(
    *,
    staging_root: Path,
    basebackup_dir: Path | None,
    wal_archive_dir: Path | None,
    pitr_private_key: x25519.X25519PrivateKey | None,
    expected_wal_segment_size: int | None,
) -> list[RetentionArtifactRecord]:
    effective_bb_dir = basebackup_dir if basebackup_dir is not None else (staging_root / "basebackups")
    if effective_bb_dir.is_symlink():
        raise BackupRetentionError("Basebackup directory must not be a symbolic link")
    if not effective_bb_dir.exists():
        return []
    resolved_bb = resolve_contained_path(staging_root, effective_bb_dir, label="basebackup directory")
    records: list[RetentionArtifactRecord] = []

    for sub in sorted(resolved_bb.iterdir(), key=lambda p: p.name):
        if sub.is_symlink():
            records.append(
                RetentionArtifactRecord(
                    kind="basebackup",
                    artifact_id=sub.name,
                    created_at_utc="1970-01-01T00:00:00Z",
                    manifest_path=sub,
                    delete_paths=(),
                    verified=False,
                    error="Basebackup entry is a symbolic link",
                )
            )
            continue
        if not sub.is_dir():
            continue
        mf_path = sub / f"{sub.name}.pitr.manifest.json"
        created_at = "1970-01-01T00:00:00Z"
        try:
            contained_sub = resolve_contained_path(resolved_bb, sub, label="basebackup snapshot dir")
            contained_mf = resolve_contained_path(contained_sub, mf_path, label="basebackup manifest")
            doc, _ = verify_basebackup(contained_mf, private_key=pitr_private_key)
            created_at = str(doc.get("created_at_utc") or created_at)
            start_seg: str | None = None
            end_seg: str | None = None
            timeline: int | None = None
            pg_mf_path = contained_sub / str(doc["pg_manifest_filename"])
            if wal_archive_dir is not None and wal_archive_dir.is_dir() and not wal_archive_dir.is_symlink():
                info = validate_basebackup_consistency(
                    pg_mf_path,
                    basebackup_id=str(doc["basebackup_id"]),
                    wal_archive_dir=wal_archive_dir,
                    expected_segment_size=expected_wal_segment_size,
                )
                start_seg = info.start_segment
                end_seg = info.end_segment
                timeline = info.timeline
            records.append(
                RetentionArtifactRecord(
                    kind="basebackup",
                    artifact_id=str(doc["basebackup_id"]),
                    created_at_utc=created_at,
                    manifest_path=contained_mf,
                    delete_paths=(contained_sub,),
                    verified=True,
                    pitr_start_segment=start_seg,
                    pitr_end_segment=end_seg,
                    pitr_timeline=timeline,
                )
            )
        except Exception as exc:
            records.append(
                RetentionArtifactRecord(
                    kind="basebackup",
                    artifact_id=sub.name,
                    created_at_utc=created_at,
                    manifest_path=mf_path,
                    delete_paths=(),
                    verified=False,
                    error=sanitize_monitoring_text(str(exc)),
                )
            )
    return records


def _assign_gfs_tiers(
    verified_records: Sequence[RetentionArtifactRecord],
    *,
    policy: GfsRetentionPolicy,
    now: datetime,
) -> dict[Path, tuple[str, str]]:
    """Assign daily/weekly/monthly GFS tier reasons keyed by manifest path (newest first)."""
    sorted_desc = sorted(
        verified_records,
        key=lambda r: (parse_utc_iso(r.created_at_utc), r.artifact_id),
        reverse=True,
    )
    retained_tiers: dict[Path, tuple[str, str]] = {}
    weekly_winners: dict[tuple[int, int], RetentionArtifactRecord] = {}
    monthly_winners: dict[tuple[int, int], RetentionArtifactRecord] = {}

    for rec in sorted_desc:
        created_dt = parse_utc_iso(rec.created_at_utc)
        age = now - created_dt
        if age < timedelta(days=policy.daily_keep_days):
            retained_tiers[rec.manifest_path] = (
                "daily",
                f"Within daily retention window ({policy.daily_keep_days}d)",
            )
        iso_year, iso_week, _ = created_dt.isocalendar()
        if (iso_year, iso_week) not in weekly_winners and age < timedelta(weeks=policy.weekly_keep_weeks):
            weekly_winners[(iso_year, iso_week)] = rec
        month_key = (created_dt.year, created_dt.month)
        if month_key not in monthly_winners and age < timedelta(days=policy.monthly_keep_months * 31):
            monthly_winners[month_key] = rec

    for (yr, wk), rec in weekly_winners.items():
        if rec.manifest_path not in retained_tiers:
            retained_tiers[rec.manifest_path] = (
                "weekly",
                f"Selected weekly GFS snapshot ({yr}-W{wk:02d})",
            )
    for (yr, mo), rec in monthly_winners.items():
        if rec.manifest_path not in retained_tiers:
            retained_tiers[rec.manifest_path] = (
                "monthly",
                f"Selected monthly GFS snapshot ({yr}-{mo:02d})",
            )
    return retained_tiers


def _evaluate_pitr_protected_basebackups(
    basebackups: Sequence[RetentionArtifactRecord],
    *,
    wal_archive_dir: Path | None,
    expected_wal_segment_size: int | None,
) -> set[Path]:
    """Protect every verified basebackup required as a PITR anchor for archived WAL segments."""
    verified_bb = [b for b in basebackups if b.verified]
    if not verified_bb:
        return set()
    protected: set[Path] = set()
    sorted_desc = sorted(
        verified_bb,
        key=lambda r: (parse_utc_iso(r.created_at_utc), r.artifact_id),
        reverse=True,
    )
    # Always protect newest verified basebackup for active PITR recovery.
    protected.add(sorted_desc[0].manifest_path)

    if wal_archive_dir is not None and wal_archive_dir.is_dir() and not wal_archive_dir.is_symlink():
        wal_inv = verify_wal_archive(
            wal_archive_dir,
            require_checksums=True,
            expected_segment_size=expected_wal_segment_size,
        )
        if wal_inv.segment_count > 0 and wal_inv.earliest_segment and wal_inv.latest_segment:
            wal_tl_set = set(wal_inv.timelines)
            earliest = wal_inv.earliest_segment
            latest = wal_inv.latest_segment
            for bb in sorted_desc:
                if bb.pitr_start_segment is None or bb.pitr_end_segment is None or bb.pitr_timeline is None:
                    protected.add(bb.manifest_path)
                    continue
                if bb.pitr_timeline in wal_tl_set and earliest <= bb.pitr_end_segment and bb.pitr_start_segment <= latest:
                    protected.add(bb.manifest_path)
            # Also keep the latest verified basebackup preceding earliest_segment if none overlaps strictly.
            if len(protected) == 1:
                for bb in sorted_desc:
                    if bb.pitr_start_segment and bb.pitr_start_segment <= earliest:
                        protected.add(bb.manifest_path)
                        break
    return protected


def _delete_contained_path(staging_root: Path, path: Path) -> bool:
    """Safely remove a staging file or basebackup directory strictly within staging_root."""
    contained = resolve_contained_path(staging_root, path, label="retention expiry target")
    if contained == staging_root:
        raise BackupRetentionError("Refusing to delete staging root directory itself")
    if contained.is_symlink():
        raise BackupRetentionError(f"Refusing to delete symlink target: {contained.name}")
    if contained.is_dir():
        # Verify no symlinks inside subtree before recursive removal.
        for root, dirs, files in os.walk(contained, followlinks=False):
            root_path = Path(root)
            for name in (*dirs, *files):
                candidate = root_path / name
                if candidate.is_symlink():
                    raise BackupRetentionError(f"Refusing to delete subtree containing symlink: {name}")
        shutil.rmtree(contained)
        return True
    if contained.is_file():
        contained.unlink()
        return True
    return False


def execute_backup_retention(
    *,
    staging_store: BackupStagingStore,
    policy: GfsRetentionPolicy | None = None,
    dry_run: bool = True,
    approve_destructive: bool = False,
    postgres_private_key: x25519.X25519PrivateKey | None = None,
    ledger_private_key: x25519.X25519PrivateKey | None = None,
    pitr_private_key: x25519.X25519PrivateKey | None = None,
    basebackup_dir: Path | None = None,
    wal_archive_dir: Path | None = None,
    expected_wal_segment_size: int | None = None,
    offhost_target: OffHostBackupTarget | None = None,
    monitoring_store: BackupMonitoringStore | None = None,
    now: datetime | None = None,
) -> RetentionExecutionResult:
    """Evaluate GFS retention with mandatory protections; prune local staging only when explicitly approved."""
    if not dry_run and not approve_destructive:
        raise BackupRetentionApprovalError(
            "Destructive backup retention requires approve_destructive=True alongside dry_run=False"
        )

    active_policy = policy or GfsRetentionPolicy()
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    resolved_staging = validate_safe_directory(staging_store.root_dir, label="staging root")

    with acquire_backup_operation_lock(resolved_staging):
        try:
            coord_records, linked_manifests = _collect_coordinated_records(
                staging_store,
                staging_root=resolved_staging,
                postgres_private_key=postgres_private_key,
                ledger_private_key=ledger_private_key,
            )
            pg_records = _collect_standalone_pg_records(
                staging_store,
                staging_root=resolved_staging,
                exclude_manifests=linked_manifests,
                postgres_private_key=postgres_private_key,
            )
            ledger_records = _collect_ledger_records(
                staging_store,
                staging_root=resolved_staging,
                ledger_private_key=ledger_private_key,
            )
            bb_records = _collect_basebackup_records(
                staging_root=resolved_staging,
                basebackup_dir=basebackup_dir,
                wal_archive_dir=wal_archive_dir,
                pitr_private_key=pitr_private_key,
                expected_wal_segment_size=expected_wal_segment_size,
            )

            pitr_protected = _evaluate_pitr_protected_basebackups(
                bb_records,
                wal_archive_dir=wal_archive_dir,
                expected_wal_segment_size=expected_wal_segment_size,
            )

            # Evaluate DB/coordinated backup GFS retention + min_keep_sets + latest known-good protection.
            verified_coord = sorted(
                [r for r in coord_records if r.verified],
                key=lambda r: (parse_utc_iso(r.created_at_utc), r.artifact_id),
                reverse=True,
            )
            verified_pg = sorted(
                [r for r in pg_records if r.verified],
                key=lambda r: (parse_utc_iso(r.created_at_utc), r.artifact_id),
                reverse=True,
            )
            verified_ledger = sorted(
                [r for r in ledger_records if r.verified],
                key=lambda r: (parse_utc_iso(r.created_at_utc), r.artifact_id),
                reverse=True,
            )
            verified_bb = sorted(
                [r for r in bb_records if r.verified],
                key=lambda r: (parse_utc_iso(r.created_at_utc), r.artifact_id),
                reverse=True,
            )

            coord_tiers = _assign_gfs_tiers(verified_coord, policy=active_policy, now=current)
            pg_tiers = _assign_gfs_tiers(verified_pg, policy=active_policy, now=current)
            bb_tiers = _assign_gfs_tiers(verified_bb, policy=active_policy, now=current)

            # Track ledger manifests linked to retained coordinated pairs so ledger packages outlive daily DB pruning.
            retained_linked_ledgers: set[Path] = set()
            latest_coord_mf = verified_coord[0].manifest_path if verified_coord else None
            latest_pg_mf = verified_pg[0].manifest_path if verified_pg else None
            latest_ledger_mf = verified_ledger[0].manifest_path if verified_ledger else None

            plan_items: list[RetentionPlanItem] = []
            eligible_for_delete: list[RetentionArtifactRecord] = []

            for idx, rec in enumerate(verified_coord):
                is_known_good = active_policy.protect_latest_verified and rec.manifest_path == latest_coord_mf
                within_min = idx < active_policy.min_keep_sets
                tier_info = coord_tiers.get(rec.manifest_path)
                if is_known_good or within_min or tier_info is not None:
                    reason = (
                        "Latest verified known-good coordinated backup"
                        if is_known_good
                        else (
                            f"Within minimum retained sets ({active_policy.min_keep_sets})"
                            if within_min
                            else tier_info[1]  # type: ignore[index]
                        )
                    )
                    if rec.linked_ledger_manifest is not None:
                        retained_linked_ledgers.add(rec.linked_ledger_manifest)
                    plan_items.append(
                        RetentionPlanItem(
                            kind="coordinated",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="retain",
                            tier=(tier_info[0] if tier_info else "known_good"),
                            reason=reason,
                            known_good_protected=is_known_good,
                            ledger_protected=(rec.linked_ledger_manifest is not None),
                        )
                    )
                else:
                    # Only PostgreSQL dump + coord manifest are eligible here; ledger package is evaluated by ledger_keep_days!
                    eligible_for_delete.append(rec)
                    plan_items.append(
                        RetentionPlanItem(
                            kind="coordinated",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="eligible_for_archive_expiry",
                            tier=None,
                            reason="Outside GFS daily/weekly/monthly retention windows",
                            delete_paths=tuple(str(p) for p in rec.delete_paths),
                        )
                    )

            for rec in [r for r in coord_records if not r.verified]:
                if rec.linked_ledger_manifest is not None:
                    retained_linked_ledgers.add(rec.linked_ledger_manifest)
                plan_items.append(
                    RetentionPlanItem(
                        kind="coordinated",
                        artifact_id=rec.artifact_id,
                        created_at_utc=rec.created_at_utc,
                        action="hold_unverified",
                        tier=None,
                        reason=f"Held unverified: {rec.error or 'verification failed'}",
                        ledger_protected=(rec.linked_ledger_manifest is not None),
                    )
                )

            for idx, rec in enumerate(verified_pg):
                is_known_good = active_policy.protect_latest_verified and rec.manifest_path == latest_pg_mf
                within_min = idx < active_policy.min_keep_sets
                tier_info = pg_tiers.get(rec.manifest_path)
                if is_known_good or within_min or tier_info is not None:
                    reason = (
                        "Latest verified standalone PostgreSQL backup"
                        if is_known_good
                        else (
                            f"Within minimum retained sets ({active_policy.min_keep_sets})"
                            if within_min
                            else tier_info[1]  # type: ignore[index]
                        )
                    )
                    plan_items.append(
                        RetentionPlanItem(
                            kind="postgres",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="retain",
                            tier=(tier_info[0] if tier_info else "known_good"),
                            reason=reason,
                            known_good_protected=is_known_good,
                        )
                    )
                else:
                    eligible_for_delete.append(rec)
                    plan_items.append(
                        RetentionPlanItem(
                            kind="postgres",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="eligible_for_archive_expiry",
                            tier=None,
                            reason="Outside GFS daily/weekly/monthly retention windows",
                            delete_paths=tuple(str(p) for p in rec.delete_paths),
                        )
                    )

            for rec in [r for r in pg_records if not r.verified]:
                plan_items.append(
                    RetentionPlanItem(
                        kind="postgres",
                        artifact_id=rec.artifact_id,
                        created_at_utc=rec.created_at_utc,
                        action="hold_unverified",
                        tier=None,
                        reason=f"Held unverified: {rec.error or 'verification failed'}",
                    )
                )

            for rec in verified_bb:
                is_pitr = rec.manifest_path in pitr_protected
                is_known_good = active_policy.protect_latest_verified and rec == verified_bb[0]
                tier_info = bb_tiers.get(rec.manifest_path)
                if is_pitr or is_known_good or tier_info is not None:
                    reason = (
                        "Required for WAL/PITR recovery continuity"
                        if is_pitr
                        else tier_info[1]  # type: ignore[index]
                    )
                    plan_items.append(
                        RetentionPlanItem(
                            kind="basebackup",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="retain",
                            tier=("pitr_anchor" if is_pitr else (tier_info[0] if tier_info else "known_good")),
                            reason=reason,
                            known_good_protected=is_known_good,
                            pitr_dependency_protected=is_pitr,
                        )
                    )
                else:
                    eligible_for_delete.append(rec)
                    plan_items.append(
                        RetentionPlanItem(
                            kind="basebackup",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="eligible_for_archive_expiry",
                            tier=None,
                            reason="Outside GFS window and not referenced by active WAL archive",
                            delete_paths=tuple(str(p) for p in rec.delete_paths),
                        )
                    )

            for rec in [r for r in bb_records if not r.verified]:
                plan_items.append(
                    RetentionPlanItem(
                        kind="basebackup",
                        artifact_id=rec.artifact_id,
                        created_at_utc=rec.created_at_utc,
                        action="hold_unverified",
                        tier=None,
                        reason=f"Held unverified basebackup: {rec.error or 'verification failed'}",
                        pitr_dependency_protected=True,
                    )
                )

            # Audit-ledger backup retention (strictly protects checkpoints, min keep, and linked coordinated backups).
            for rec in verified_ledger:
                age = current - parse_utc_iso(rec.created_at_utc)
                is_latest = rec.manifest_path == latest_ledger_mf
                is_linked = rec.manifest_path in retained_linked_ledgers
                in_ledger_window = age < timedelta(days=active_policy.ledger_keep_days)
                if is_latest or is_linked or in_ledger_window:
                    reason = (
                        "Latest verified audit-ledger checkpoint archive"
                        if is_latest
                        else (
                            "Linked to retained or held coordinated backup"
                            if is_linked
                            else f"Within audit ledger retention window ({active_policy.ledger_keep_days}d)"
                        )
                    )
                    plan_items.append(
                        RetentionPlanItem(
                            kind="ledger",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="retain",
                            tier="ledger",
                            reason=reason,
                            known_good_protected=is_latest,
                            ledger_protected=True,
                        )
                    )
                else:
                    eligible_for_delete.append(rec)
                    plan_items.append(
                        RetentionPlanItem(
                            kind="ledger",
                            artifact_id=rec.artifact_id,
                            created_at_utc=rec.created_at_utc,
                            action="eligible_for_archive_expiry",
                            tier=None,
                            reason=f"Older than audit ledger retention window ({active_policy.ledger_keep_days}d)",
                            delete_paths=tuple(str(p) for p in rec.delete_paths),
                        )
                    )

            for rec in [r for r in ledger_records if not r.verified]:
                plan_items.append(
                    RetentionPlanItem(
                        kind="ledger",
                        artifact_id=rec.artifact_id,
                        created_at_utc=rec.created_at_utc,
                        action="hold_unverified",
                        tier=None,
                        reason=f"Held unverified audit-ledger backup: {rec.error or 'verification failed'}",
                        ledger_protected=True,
                    )
                )

            # Inventory remote WORM-locked objects explicitly; never delete immutable WORM objects.
            if offhost_target is not None:
                for remote_obj in offhost_target.list_objects():
                    if remote_obj.immutable:
                        plan_items.append(
                            RetentionPlanItem(
                                kind="offhost_worm",
                                artifact_id=remote_obj.remote_key,
                                created_at_utc=remote_obj.stored_at_utc,
                                action="retain_worm_immutable",
                                tier="worm",
                                reason="Protected immutable WORM object on off-host storage",
                                ledger_protected=True,
                                worm_protected=True,
                            )
                        )

            deleted_paths: list[str] = []
            expired_count = 0
            if not dry_run and approve_destructive:
                seen_deleted: set[Path] = set()
                for rec in eligible_for_delete:
                    removed_any = False
                    for target_path in rec.delete_paths:
                        if target_path in seen_deleted:
                            continue
                        if _delete_contained_path(resolved_staging, target_path):
                            seen_deleted.add(target_path)
                            deleted_paths.append(str(target_path))
                            removed_any = True
                    if removed_any:
                        expired_count += 1

            retained_cnt = sum(1 for i in plan_items if i.action in {"retain", "retain_worm_immutable"})
            eligible_cnt = sum(1 for i in plan_items if i.action == "eligible_for_archive_expiry")
            held_cnt = sum(1 for i in plan_items if i.action == "hold_unverified")
            pitr_cnt = sum(1 for i in plan_items if i.pitr_dependency_protected)
            worm_cnt = sum(1 for i in plan_items if i.worm_protected)

            evaluated_str = utc_now_iso(current)
            if monitoring_store is not None:
                monitoring_store.record_retention_result(
                    run_at_utc=evaluated_str,
                    dry_run=dry_run,
                    retained_count=retained_cnt,
                    expired_count=expired_count,
                    held_unverified_count=held_cnt,
                    pitr_protected_count=pitr_cnt,
                    worm_protected_count=worm_cnt,
                    error_message=None,
                )

            return RetentionExecutionResult(
                evaluated_at_utc=evaluated_str,
                dry_run=dry_run,
                approved=approve_destructive,
                items=tuple(plan_items),
                retained_count=retained_cnt,
                eligible_expiry_count=eligible_cnt,
                expired_count=expired_count,
                held_unverified_count=held_cnt,
                pitr_protected_count=pitr_cnt,
                worm_protected_count=worm_cnt,
                deleted_paths=tuple(deleted_paths),
            )
        except Exception as exc:
            if monitoring_store is not None:
                monitoring_store.record_retention_result(
                    run_at_utc=utc_now_iso(current),
                    dry_run=dry_run,
                    retained_count=0,
                    expired_count=0,
                    held_unverified_count=0,
                    pitr_protected_count=0,
                    worm_protected_count=0,
                    error_message=str(exc),
                )
            raise
