"""S3-compatible off-host backup storage adapter with TLS, SigV4, multipart upload, Object Lock, and remote DR."""
from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import tempfile
import time
from typing import Any
from urllib.parse import quote, urlencode, urlparse
import xml.etree.ElementTree as ET

from cryptography.hazmat.primitives.asymmetric import x25519
import httpx

from ..audit.ledger_backup import (
    LedgerBackupError,
    LedgerVerificationResult,
    backup_audit_ledger,
    verify_ledger_backup,
)
from .backup import (
    DEFAULT_CHUNK_SIZE,
    BackupError,
    _atomic_write_json,
    _is_strict_int,
    resolve_database_url_from_env,
)
from .backup_monitoring import (
    BackupMonitoringStore,
    parse_utc_iso,
    sanitize_monitoring_text,
    utc_now_iso,
)
from .backup_orchestrator import (
    CoordinatedRecoveryResult,
    CoordinatedVerificationResult,
    LocalEncryptedStagingStore,
    OffHostBackupTarget,
    RemoteBackupObject,
    _validate_remote_key,
    restore_coordinated_backup,
    verify_coordinated_backup,
)

_S3_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_VALID_OBJECT_LOCK_MODES = frozenset({"COMPLIANCE", "GOVERNANCE"})
_VALID_ADDRESSING_STYLES = frozenset({"path", "virtual"})
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_DEFAULT_MULTIPART_THRESHOLD_BYTES = 8 * 1024 * 1024
_DEFAULT_MULTIPART_PART_SIZE_BYTES = 5 * 1024 * 1024
_MIN_PART_SIZE_FOR_S3_COMPAT = 1024  # Allows bounded multipart testing while production defaults to 5 MiB.


class RemoteStorageError(BackupError):
    """Base failure for off-host remote object storage operations."""


class RemoteCredentialError(RemoteStorageError):
    """Authentication or authorization failure against remote storage (fail-closed, non-retryable)."""


class RemoteObjectImmutableError(RemoteStorageError):
    """Raised on attempted overwrite, missing lock configuration, or deletion of immutable WORM objects."""


class RemoteObjectNotFoundError(RemoteStorageError):
    """Raised when an expected remote backup or manifest object does not exist."""


@dataclass(frozen=True)
class RemoteImmutableObjectRecord:
    remote_key: str
    version_id: str | None
    etag: str | None
    size_bytes: int
    sha256: str
    immutable: bool
    object_lock_mode: str | None
    retain_until_utc: str | None
    stored_at_utc: str


@dataclass(frozen=True)
class RemoteLedgerReplicationResult:
    backup_id: str
    manifest_remote_key: str
    artifact_remote_key: str
    manifest_version_id: str | None
    artifact_version_id: str | None
    object_lock_mode: str
    retain_until_utc: str
    checkpoint_count: int
    min_sequence: int | None
    max_sequence: int | None
    trusted_key_ids: tuple[str, ...]
    ciphertext_sha256: str
    size_bytes: int
    immutable_object_ids: tuple[str, ...]


@dataclass(frozen=True)
class RemoteCoordinatedInventoryItem:
    coordination_id: str
    created_at_utc: str
    coordination_remote_key: str
    postgres_backup_id: str
    postgres_artifact_key: str
    postgres_manifest_key: str
    ledger_backup_id: str
    ledger_artifact_key: str
    ledger_manifest_key: str
    pair_digest_sha256: str
    ledger_immutable: bool
    ledger_lock_mode: str | None
    ledger_retain_until_utc: str | None
    ledger_version_id: str | None


def _resolve_secret_env_or_file(direct_env: str, file_env: str) -> str:
    return resolve_database_url_from_env(direct_env, file_env)


@dataclass(frozen=True)
class S3RemoteStorageConfig:
    endpoint_url: str
    bucket: str
    region: str = "us-east-1"
    prefix: str = ""
    addressing_style: str = "path"
    access_key_id: str = field(default="", repr=False)
    secret_access_key: str = field(default="", repr=False)
    tls_ca_cert_file: Path | None = None
    require_bucket_object_lock: bool = True
    object_lock_mode: str = "COMPLIANCE"
    object_lock_retention_days: int = 365
    multipart_threshold_bytes: int = _DEFAULT_MULTIPART_THRESHOLD_BYTES
    multipart_part_size_bytes: int = _DEFAULT_MULTIPART_PART_SIZE_BYTES
    max_retries: int = 3
    initial_backoff_seconds: float = 0.25
    max_backoff_seconds: float = 5.0
    request_timeout_seconds: float = 30.0
    allow_insecure_http_for_tests: bool = False

    def __post_init__(self) -> None:
        cleaned_ep = self.endpoint_url.strip().rstrip("/")
        parsed = urlparse(cleaned_ep)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise RemoteStorageError("Remote storage endpoint_url must be a valid URL")
        if parsed.scheme != "https":
            host = (parsed.hostname or "").lower()
            if not (self.allow_insecure_http_for_tests and host in {"127.0.0.1", "localhost", "::1"}):
                raise RemoteStorageError("Remote object storage requires HTTPS endpoint_url")
        object.__setattr__(self, "endpoint_url", cleaned_ep)

        if not _S3_BUCKET_RE.fullmatch(self.bucket) or ".." in self.bucket:
            raise RemoteStorageError(f"Invalid S3 bucket name: {self.bucket!r}")
        if not self.region or not self.region.strip():
            raise RemoteStorageError("Remote storage region must be non-empty")
        if self.addressing_style not in _VALID_ADDRESSING_STYLES:
            raise RemoteStorageError("addressing_style must be 'path' or 'virtual'")
        if self.prefix:
            clean_prefix = _validate_remote_key(self.prefix.strip("/"))
            object.__setattr__(self, "prefix", clean_prefix)
        if not self.access_key_id or not self.secret_access_key:
            raise RemoteCredentialError("Remote storage access_key_id and secret_access_key are required")
        if self.tls_ca_cert_file is not None:
            if (
                self.tls_ca_cert_file.is_symlink()
                or not self.tls_ca_cert_file.is_file()
                or self.tls_ca_cert_file.stat().st_size == 0
            ):
                raise RemoteStorageError("tls_ca_cert_file must name a non-empty regular file")
        if self.object_lock_mode not in _VALID_OBJECT_LOCK_MODES:
            raise RemoteObjectImmutableError("object_lock_mode must be 'COMPLIANCE' or 'GOVERNANCE'")
        if not _is_strict_int(self.object_lock_retention_days) or not 1 <= self.object_lock_retention_days <= 36500:
            raise RemoteObjectImmutableError("object_lock_retention_days must be between 1 and 36500")
        if not _is_strict_int(self.multipart_threshold_bytes) or self.multipart_threshold_bytes < _MIN_PART_SIZE_FOR_S3_COMPAT:
            raise RemoteStorageError("multipart_threshold_bytes must be >= 1024")
        if not _is_strict_int(self.multipart_part_size_bytes) or self.multipart_part_size_bytes < _MIN_PART_SIZE_FOR_S3_COMPAT:
            raise RemoteStorageError("multipart_part_size_bytes must be >= 1024")
        if not _is_strict_int(self.max_retries) or not 1 <= self.max_retries <= 10:
            raise RemoteStorageError("max_retries must be between 1 and 10")
        if self.initial_backoff_seconds < 0 or self.max_backoff_seconds < self.initial_backoff_seconds:
            raise RemoteStorageError("Invalid retry backoff bounds")

    @classmethod
    def from_environment(
        cls,
        *,
        endpoint_url: str | None = None,
        bucket: str | None = None,
        region: str | None = None,
        prefix: str | None = None,
        addressing_style: str | None = None,
        tls_ca_cert_file: Path | None = None,
        object_lock_mode: str | None = None,
        object_lock_retention_days: int | None = None,
    ) -> "S3RemoteStorageConfig":
        ep = endpoint_url or os.getenv("P072_REMOTE_ENDPOINT_URL", "")
        bkt = bucket or os.getenv("P072_REMOTE_BUCKET", "")
        reg = region or os.getenv("P072_REMOTE_REGION", "us-east-1")
        pfx = prefix if prefix is not None else os.getenv("P072_REMOTE_PREFIX", "")
        style = addressing_style or os.getenv("P072_REMOTE_ADDRESSING_STYLE", "path")
        ca_env = os.getenv("P072_REMOTE_TLS_CA_CERT_FILE")
        ca_path = tls_ca_cert_file if tls_ca_cert_file is not None else (Path(ca_env) if ca_env else None)
        lock_mode = object_lock_mode or os.getenv("P072_REMOTE_OBJECT_LOCK_MODE", "COMPLIANCE")
        ret_days = (
            object_lock_retention_days
            if object_lock_retention_days is not None
            else int(os.getenv("P072_REMOTE_RETENTION_DAYS", "365"))
        )
        access_key = _resolve_secret_env_or_file(
            "P072_REMOTE_ACCESS_KEY_ID", "P072_REMOTE_ACCESS_KEY_ID_FILE"
        )
        secret_key = _resolve_secret_env_or_file(
            "P072_REMOTE_SECRET_ACCESS_KEY", "P072_REMOTE_SECRET_ACCESS_KEY_FILE"
        )
        return cls(
            endpoint_url=ep,
            bucket=bkt,
            region=reg,
            prefix=pfx,
            addressing_style=style,
            access_key_id=access_key,
            secret_access_key=secret_key,
            tls_ca_cert_file=ca_path,
            object_lock_mode=lock_mode,
            object_lock_retention_days=ret_days,
        )


def _aws_encode_path(path: str) -> str:
    return quote(path, safe="/~")


def _sign_s3_v4_headers(
    *,
    method: str,
    url: str,
    region: str,
    access_key_id: str,
    secret_access_key: str,
    headers: dict[str, str],
    payload_sha256: str,
    amz_dt: datetime | None = None,
) -> dict[str, str]:
    now = (amz_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    parsed = urlparse(url)

    signed_input: dict[str, str] = {k.lower(): v.strip() for k, v in headers.items()}
    signed_input["host"] = parsed.netloc
    signed_input["x-amz-date"] = amz_date
    signed_input["x-amz-content-sha256"] = payload_sha256

    sorted_keys = sorted(signed_input.keys())
    canonical_headers = "".join(f"{k}:{signed_input[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_qs_items: list[tuple[str, str]] = []
    if parsed.query:
        for raw_pair in parsed.query.split("&"):
            if "=" in raw_pair:
                k, v = raw_pair.split("=", 1)
            else:
                k, v = raw_pair, ""
            canonical_qs_items.append((quote(k, safe="~"), quote(v, safe="~")))
    canonical_qs_items.sort()
    canonical_querystring = "&".join(f"{k}={v}" for k, v in canonical_qs_items)

    canonical_uri = _aws_encode_path(parsed.path or "/")
    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_sha256,
        ]
    )
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(f"AWS4{secret_access_key}".encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = dict(headers)
    out["x-amz-date"] = amz_date
    out["x-amz-content-sha256"] = payload_sha256
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


def _sha256_and_md5_file(path: Path) -> tuple[str, str, int]:
    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            sha.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    return sha.hexdigest(), base64.b64encode(md5.digest()).decode("ascii"), size


def _parse_xml_root(body: bytes) -> ET.Element:
    try:
        return ET.fromstring(body)
    except ET.ParseError as exc:
        raise RemoteStorageError("Malformed XML response from S3 storage") from exc


def _xml_text(root: ET.Element, suffix: str) -> str | None:
    for elem in root.iter():
        if elem.tag == suffix or elem.tag.endswith(f"}}{suffix}"):
            return elem.text
    return None


class S3RemoteBackupTarget:
    """S3-compatible OffHostBackupTarget supporting TLS verification, multipart upload, and Object Lock."""

    def __init__(
        self,
        config: S3RemoteStorageConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self._sleep = sleep_fn
        self._verified_bucket_lock = False
        verify_arg: ssl.SSLContext | bool = True
        if config.tls_ca_cert_file is not None:
            ctx = ssl.create_default_context(cafile=str(config.tls_ca_cert_file))
            verify_arg = ctx
        client_kwargs: dict[str, Any] = {
            "verify": verify_arg,
            "timeout": config.request_timeout_seconds,
            "follow_redirects": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client = httpx.Client(**client_kwargs)

    def close(self) -> None:
        self._client.close()

    def _full_object_key(self, remote_key: str) -> str:
        clean = _validate_remote_key(remote_key)
        if self.config.prefix:
            return f"{self.config.prefix}/{clean}"
        return clean

    def _strip_prefix(self, full_key: str) -> str:
        if self.config.prefix and full_key.startswith(f"{self.config.prefix}/"):
            return full_key[len(self.config.prefix) + 1 :]
        return full_key

    def _build_url(self, full_key: str = "", *, query: dict[str, str] | None = None) -> str:
        parsed = urlparse(self.config.endpoint_url)
        encoded_key = quote(full_key, safe="/~._-") if full_key else ""
        if self.config.addressing_style == "virtual":
            host_netloc = f"{self.config.bucket}.{parsed.netloc}"
            path = f"/{encoded_key}" if encoded_key else "/"
        else:
            host_netloc = parsed.netloc
            base_path = parsed.path.rstrip("/")
            if encoded_key:
                path = f"{base_path}/{self.config.bucket}/{encoded_key}"
            else:
                path = f"{base_path}/{self.config.bucket}"
        url = f"{parsed.scheme}://{host_netloc}{path}"
        if query:
            # S3 subresource keys like "uploads" or "object-lock" preserve empty suffix formatting cleanly.
            qs_parts = []
            for k in sorted(query.keys()):
                v = query[k]
                if v == "":
                    qs_parts.append(quote(k, safe="~"))
                else:
                    qs_parts.append(f"{quote(k, safe='~')}={quote(v, safe='~')}")
            url = f"{url}?{'&'.join(qs_parts)}"
        return url

    def _scrub(self, text: str | None) -> str:
        return sanitize_monitoring_text(
            text or "",
            self.config.access_key_id,
            self.config.secret_access_key,
        ) or ""

    def _request(
        self,
        method: str,
        full_key: str = "",
        *,
        query: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        content: bytes = b"",
    ) -> httpx.Response:
        url = self._build_url(full_key, query=query)
        payload_sha = hashlib.sha256(content).hexdigest()
        last_exc: Exception | None = None

        for attempt in range(1, self.config.max_retries + 1):
            signed_headers = _sign_s3_v4_headers(
                method=method,
                url=url,
                region=self.config.region,
                access_key_id=self.config.access_key_id,
                secret_access_key=self.config.secret_access_key,
                headers=dict(headers or {}),
                payload_sha256=payload_sha,
            )
            try:
                resp = self._client.request(method, url, headers=signed_headers, content=content)
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < self.config.max_retries:
                    backoff = min(
                        self.config.max_backoff_seconds,
                        self.config.initial_backoff_seconds * (2 ** (attempt - 1)),
                    )
                    self._sleep(backoff)
                    continue
                raise RemoteStorageError(
                    f"Remote storage transport error ({type(exc).__name__}): {self._scrub(str(exc))}"
                ) from exc

            if resp.status_code in {401, 403}:
                raise RemoteCredentialError(
                    f"Remote storage rejected credentials or permissions (HTTP {resp.status_code})"
                )
            if resp.status_code == 404:
                return resp
            if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < self.config.max_retries:
                backoff = min(
                    self.config.max_backoff_seconds,
                    self.config.initial_backoff_seconds * (2 ** (attempt - 1)),
                )
                self._sleep(backoff)
                continue
            if resp.status_code >= 400:
                detail = self._scrub(resp.text[:300])
                if resp.status_code == 409 or "object lock" in detail.lower() or "immutable" in detail.lower():
                    raise RemoteObjectImmutableError(
                        f"Remote storage rejected immutable conflict (HTTP {resp.status_code}): {detail}"
                    )
                raise RemoteStorageError(
                    f"Remote storage request failed (HTTP {resp.status_code}): {detail}"
                )
            return resp

        raise RemoteStorageError(f"Remote storage exhausted retries ({type(last_exc).__name__})")

    def validate_bucket_object_lock(self) -> None:
        """Verify target bucket has S3 Object Lock enabled before uploading immutable objects."""
        if self.config.object_lock_mode not in _VALID_OBJECT_LOCK_MODES:
            raise RemoteObjectImmutableError("Invalid Object Lock mode configured")
        if self.config.object_lock_retention_days < 1:
            raise RemoteObjectImmutableError("Object Lock retention must be >= 1 day")
        resp = self._request("GET", "", query={"object-lock": ""})
        if resp.status_code == 404:
            raise RemoteObjectImmutableError("Target S3 bucket does not have Object Lock configuration enabled")
        root = _parse_xml_root(resp.content)
        enabled = (_xml_text(root, "ObjectLockEnabled") or "").strip()
        if enabled != "Enabled":
            raise RemoteObjectImmutableError("Target S3 bucket ObjectLockEnabled is not 'Enabled'")
        self._verified_bucket_lock = True

    def _head_raw(self, full_key: str) -> httpx.Response | None:
        resp = self._request("HEAD", full_key)
        if resp.status_code == 404:
            return None
        return resp

    def _get_object_retention_raw(self, full_key: str, *, version_id: str | None = None) -> tuple[str | None, str | None]:
        query: dict[str, str] = {"retention": ""}
        if version_id:
            query["versionId"] = version_id
        resp = self._request("GET", full_key, query=query)
        if resp.status_code == 404:
            return None, None
        root = _parse_xml_root(resp.content)
        mode = (_xml_text(root, "Mode") or "").strip() or None
        retain_until = (_xml_text(root, "RetainUntilDate") or "").strip() or None
        return mode, retain_until

    def get_record(self, remote_key: str) -> RemoteImmutableObjectRecord:
        """Inspect remote object metadata and Object Lock retention status."""
        full_key = self._full_object_key(remote_key)
        head = self._head_raw(full_key)
        if head is None:
            raise RemoteObjectNotFoundError(f"Remote object not found: {remote_key!r}")

        headers = {k.lower(): v for k, v in head.headers.items()}
        size_bytes = int(headers.get("content-length", "0"))
        sha_meta = headers.get("x-amz-meta-p072-sha256", "").strip().lower()
        version_id = headers.get("x-amz-version-id")
        etag = headers.get("etag", "").strip('"') or None
        lock_mode = headers.get("x-amz-object-lock-mode")
        retain_until = headers.get("x-amz-object-lock-retain-until-date")
        if lock_mode is None and retain_until is None:
            try:
                lock_mode, retain_until = self._get_object_retention_raw(full_key, version_id=version_id)
            except RemoteStorageError:
                pass
        immutable = bool(lock_mode in _VALID_OBJECT_LOCK_MODES and retain_until)
        last_mod = headers.get("last-modified")
        stored_utc = utc_now_iso()
        if last_mod:
            try:
                from email.utils import parsedate_to_datetime

                stored_utc = utc_now_iso(parsedate_to_datetime(last_mod))
            except Exception:
                pass

        return RemoteImmutableObjectRecord(
            remote_key=_validate_remote_key(remote_key),
            version_id=version_id,
            etag=etag,
            size_bytes=size_bytes,
            sha256=sha_meta,
            immutable=immutable,
            object_lock_mode=lock_mode,
            retain_until_utc=retain_until,
            stored_at_utc=stored_utc,
        )

    def get_metadata(self, remote_key: str) -> RemoteBackupObject:
        rec = self.get_record(remote_key)
        return RemoteBackupObject(
            remote_key=rec.remote_key,
            size_bytes=rec.size_bytes,
            sha256=rec.sha256,
            immutable=rec.immutable,
            stored_at_utc=rec.stored_at_utc,
        )

    def list_objects(self, prefix: str = "") -> list[RemoteBackupObject]:
        return [
            RemoteBackupObject(
                remote_key=rec.remote_key,
                size_bytes=rec.size_bytes,
                sha256=rec.sha256,
                immutable=rec.immutable,
                stored_at_utc=rec.stored_at_utc,
            )
            for rec in self.list_records(prefix=prefix)
        ]

    def list_records(self, prefix: str = "") -> list[RemoteImmutableObjectRecord]:
        """List objects under prefix using paginated ListObjectsV2 + immutable metadata lookup."""
        clean_sub = _validate_remote_key(prefix.strip("/")) if prefix.strip("/") else ""
        full_prefix = f"{self.config.prefix}/{clean_sub}" if self.config.prefix and clean_sub else (
            self.config.prefix or clean_sub
        )

        continuation: str | None = None
        keys: list[str] = []
        while True:
            query: dict[str, str] = {"list-type": "2"}
            if full_prefix:
                query["prefix"] = full_prefix
            if continuation:
                query["continuation-token"] = continuation
            resp = self._request("GET", "", query=query)
            root = _parse_xml_root(resp.content)
            for elem in root.iter():
                if elem.tag == "Contents" or elem.tag.endswith("}Contents"):
                    key_text = _xml_text(elem, "Key")
                    if key_text:
                        keys.append(key_text)
            truncated = (_xml_text(root, "IsTruncated") or "").lower() == "true"
            continuation = _xml_text(root, "NextContinuationToken")
            if not truncated or not continuation:
                break

        records: list[RemoteImmutableObjectRecord] = []
        for fk in sorted(set(keys)):
            rel = self._strip_prefix(fk)
            records.append(self.get_record(rel))
        return records

    def _upload_single(
        self,
        *,
        local_path: Path,
        full_key: str,
        expected_sha256: str,
        content_md5_b64: str,
        immutable: bool,
        retain_until_str: str | None,
    ) -> None:
        raw = local_path.read_bytes()
        headers: dict[str, str] = {
            "content-type": "application/octet-stream",
            "content-md5": content_md5_b64,
            "x-amz-meta-p072-sha256": expected_sha256,
        }
        if immutable and retain_until_str is not None:
            headers["x-amz-object-lock-mode"] = self.config.object_lock_mode
            headers["x-amz-object-lock-retain-until-date"] = retain_until_str
        self._request("PUT", full_key, headers=headers, content=raw)

    def _upload_multipart(
        self,
        *,
        local_path: Path,
        full_key: str,
        expected_sha256: str,
        immutable: bool,
        retain_until_str: str | None,
    ) -> None:
        init_headers: dict[str, str] = {
            "content-type": "application/octet-stream",
            "x-amz-meta-p072-sha256": expected_sha256,
        }
        if immutable and retain_until_str is not None:
            init_headers["x-amz-object-lock-mode"] = self.config.object_lock_mode
            init_headers["x-amz-object-lock-retain-until-date"] = retain_until_str

        init_resp = self._request("POST", full_key, query={"uploads": ""}, headers=init_headers)
        upload_id = (_xml_text(_parse_xml_root(init_resp.content), "UploadId") or "").strip()
        if not upload_id:
            raise RemoteStorageError("S3 CreateMultipartUpload did not return UploadId")

        parts: list[tuple[int, str]] = []
        try:
            part_size = self.config.multipart_part_size_bytes
            with local_path.open("rb") as handle:
                part_num = 1
                while True:
                    chunk = handle.read(part_size)
                    if not chunk:
                        break
                    part_md5 = base64.b64encode(
                        hashlib.md5(chunk, usedforsecurity=False).digest()
                    ).decode("ascii")
                    part_resp = self._request(
                        "PUT",
                        full_key,
                        query={"partNumber": str(part_num), "uploadId": upload_id},
                        headers={"content-md5": part_md5},
                        content=chunk,
                    )
                    etag = part_resp.headers.get("etag") or part_resp.headers.get("ETag")
                    if not etag:
                        raise RemoteStorageError(f"UploadPart {part_num} did not return ETag")
                    parts.append((part_num, etag.strip('"')))
                    part_num += 1

            if not parts:
                raise RemoteStorageError("Cannot complete multipart upload for empty file")

            complete_root = ET.Element("CompleteMultipartUpload")
            for num, etag_val in parts:
                p_el = ET.SubElement(complete_root, "Part")
                ET.SubElement(p_el, "PartNumber").text = str(num)
                ET.SubElement(p_el, "ETag").text = f'"{etag_val}"'
            complete_xml = ET.tostring(complete_root, encoding="utf-8", xml_declaration=True)
            complete_md5 = base64.b64encode(
                hashlib.md5(complete_xml, usedforsecurity=False).digest()
            ).decode("ascii")
            self._request(
                "POST",
                full_key,
                query={"uploadId": upload_id},
                headers={"content-type": "application/xml", "content-md5": complete_md5},
                content=complete_xml,
            )
        except Exception:
            try:
                self._request("DELETE", full_key, query={"uploadId": upload_id})
            except Exception:
                pass
            raise

    def upload_artifact(
        self,
        local_path: Path,
        remote_key: str,
        *,
        expected_sha256: str,
        immutable: bool = False,
    ) -> RemoteBackupObject:
        """Idempotently upload encrypted backup/ledger object with SHA-256 and Object Lock verification."""
        clean_key = _validate_remote_key(remote_key)
        if local_path.is_symlink() or not local_path.is_file():
            raise RemoteStorageError("Local upload artifact must be an existing regular file")

        actual_sha, content_md5_b64, actual_size = _sha256_and_md5_file(local_path)
        if not hmac.compare_digest(actual_sha, expected_sha256):
            raise RemoteStorageError(f"Upload SHA-256 mismatch for {clean_key!r}")

        if immutable and self.config.require_bucket_object_lock and not self._verified_bucket_lock:
            self.validate_bucket_object_lock()

        full_key = self._full_object_key(clean_key)
        existing_head = self._head_raw(full_key)
        if existing_head is not None:
            existing_rec = self.get_record(clean_key)
            if existing_rec.sha256 == expected_sha256 and existing_rec.size_bytes == actual_size:
                if not immutable or existing_rec.immutable:
                    return RemoteBackupObject(
                        remote_key=existing_rec.remote_key,
                        size_bytes=existing_rec.size_bytes,
                        sha256=existing_rec.sha256,
                        immutable=existing_rec.immutable,
                        stored_at_utc=existing_rec.stored_at_utc,
                    )
            if existing_rec.immutable or immutable:
                raise RemoteObjectImmutableError(
                    f"Refusing overwrite of existing immutable remote object {clean_key!r}"
                )

        retain_until_str: str | None = None
        if immutable:
            retain_dt = datetime.now(timezone.utc) + timedelta(days=self.config.object_lock_retention_days)
            retain_until_str = retain_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        if actual_size >= self.config.multipart_threshold_bytes:
            self._upload_multipart(
                local_path=local_path,
                full_key=full_key,
                expected_sha256=expected_sha256,
                immutable=immutable,
                retain_until_str=retain_until_str,
            )
        else:
            self._upload_single(
                local_path=local_path,
                full_key=full_key,
                expected_sha256=expected_sha256,
                content_md5_b64=content_md5_b64,
                immutable=immutable,
                retain_until_str=retain_until_str,
            )

        verified_rec = self.get_record(clean_key)
        if verified_rec.size_bytes != actual_size or not hmac.compare_digest(verified_rec.sha256, expected_sha256):
            raise RemoteStorageError(f"Post-upload remote integrity verification failed for {clean_key!r}")
        if immutable:
            if not verified_rec.immutable or verified_rec.object_lock_mode != self.config.object_lock_mode:
                raise RemoteObjectImmutableError(
                    f"Post-upload Object Lock verification failed for immutable object {clean_key!r}"
                )
            if not verified_rec.retain_until_utc or parse_utc_iso(verified_rec.retain_until_utc) <= datetime.now(timezone.utc):
                raise RemoteObjectImmutableError(
                    f"Post-upload Object Lock retain-until timestamp invalid for {clean_key!r}"
                )

        return RemoteBackupObject(
            remote_key=verified_rec.remote_key,
            size_bytes=verified_rec.size_bytes,
            sha256=verified_rec.sha256,
            immutable=verified_rec.immutable,
            stored_at_utc=verified_rec.stored_at_utc,
        )

    def download_artifact(
        self,
        remote_key: str,
        destination_path: Path,
        *,
        expected_sha256: str,
    ) -> Path:
        """Download remote object atomically to destination_path after verifying SHA-256."""
        clean_key = _validate_remote_key(remote_key)
        if destination_path.is_symlink() or destination_path.exists():
            raise RemoteStorageError("Refusing to overwrite existing download destination")

        meta = self.get_record(clean_key)
        if meta.sha256 and not hmac.compare_digest(meta.sha256, expected_sha256):
            raise RemoteStorageError(f"Remote metadata SHA-256 mismatch before download for {clean_key!r}")

        full_key = self._full_object_key(clean_key)
        url = self._build_url(full_key)
        payload_sha = hashlib.sha256(b"").hexdigest()
        signed_headers = _sign_s3_v4_headers(
            method="GET",
            url=url,
            region=self.config.region,
            access_key_id=self.config.access_key_id,
            secret_access_key=self.config.secret_access_key,
            headers={},
            payload_sha256=payload_sha,
        )

        destination_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".p072-s3-dl-", dir=str(destination_path.parent))
        tmp_path = Path(tmp_name)
        digest = hashlib.sha256()
        received = 0
        try:
            with os.fdopen(fd, "wb") as handle:
                with self._client.stream("GET", url, headers=signed_headers) as resp:
                    if resp.status_code in {401, 403}:
                        raise RemoteCredentialError(
                            f"Remote storage denied read access (HTTP {resp.status_code})"
                        )
                    if resp.status_code == 404:
                        raise RemoteObjectNotFoundError(f"Remote object missing during download: {clean_key!r}")
                    if resp.status_code >= 400:
                        raise RemoteStorageError(f"Remote download failed (HTTP {resp.status_code})")
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        handle.write(chunk)
                        digest.update(chunk)
                        received += len(chunk)
                handle.flush()
                os.fsync(handle.fileno())

            actual_sha = digest.hexdigest()
            if received != meta.size_bytes or not hmac.compare_digest(actual_sha, expected_sha256):
                raise RemoteStorageError(f"Remote download integrity mismatch for {clean_key!r}")
            os.replace(tmp_path, destination_path)
            return destination_path
        finally:
            tmp_path.unlink(missing_ok=True)

    def delete_object(self, remote_key: str) -> None:
        """Delete ONLY verified non-immutable objects; always fail closed on locked/immutable objects."""
        clean_key = _validate_remote_key(remote_key)
        rec = self.get_record(clean_key)
        if rec.immutable:
            raise RemoteObjectImmutableError(
                f"Refusing deletion of immutable WORM-locked object {clean_key!r}"
            )
        self._request("DELETE", self._full_object_key(clean_key))


def replicate_audit_ledger_remote(
    *,
    ledger_dir: Path,
    trusted_keys_file: Path,
    staging_dir: Path,
    ledger_encryption_public_key: x25519.X25519PublicKey,
    offhost_target: S3RemoteBackupTarget | OffHostBackupTarget,
    ledger_private_key: x25519.X25519PrivateKey | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    monitoring_store: BackupMonitoringStore | None = None,
) -> RemoteLedgerReplicationResult:
    """Create, verify, anti-replay check, and immutably replicate external audit checkpoint ledger off-host."""
    res = backup_audit_ledger(
        ledger_dir=ledger_dir,
        trusted_keys_file=trusted_keys_file,
        output_dir=staging_dir,
        encryption_public_key=ledger_encryption_public_key,
        chunk_size=chunk_size,
    )
    ver = verify_ledger_backup(res.manifest_path, private_key=ledger_private_key)
    manifest_doc = json.loads(res.manifest_path.read_text(encoding="utf-8"))
    manifest_sha, _ = (
        hashlib.sha256(res.manifest_path.read_bytes()).hexdigest(),
        res.manifest_path.stat().st_size,
    )
    new_max_seq = int(ver.max_sequence or 0)

    # Anti-replay verification against already-replicated remote ledger manifests.
    remote_ledger_manifests = [
        obj for obj in offhost_target.list_objects("ledger/") if obj.remote_key.endswith(".manifest.json")
    ]
    if remote_ledger_manifests:
        tmp_chk_dir = Path(tempfile.mkdtemp(prefix=".p072-remote-replay-"))
        try:
            highest_remote_seq = 0
            for idx, obj in enumerate(remote_ledger_manifests):
                dl_mf = tmp_chk_dir / f"remote-{idx}.manifest.json"
                offhost_target.download_artifact(obj.remote_key, dl_mf, expected_sha256=obj.sha256)
                rem_doc = json.loads(dl_mf.read_text(encoding="utf-8"))
                rem_max = int(rem_doc.get("max_sequence") or 0)
                if rem_max > highest_remote_seq:
                    highest_remote_seq = rem_max
                if rem_doc.get("backup_id") == res.backup_id and rem_doc.get("ciphertext_sha256") != res.ciphertext_sha256:
                    raise RemoteObjectImmutableError("Replay or conflicting digest for remote ledger backup_id")
            if new_max_seq < highest_remote_seq:
                raise LedgerBackupError(
                    f"Refusing stale or replayed ledger replication: local max_sequence {new_max_seq} < remote {highest_remote_seq}"
                )
        finally:
            shutil.rmtree(tmp_chk_dir, ignore_errors=True)

    art_key = f"ledger/{res.artifact_path.name}"
    mf_key = f"ledger/{res.manifest_path.name}"
    art_obj = offhost_target.upload_artifact(
        res.artifact_path, art_key, expected_sha256=res.ciphertext_sha256, immutable=True
    )
    mf_obj = offhost_target.upload_artifact(
        res.manifest_path, mf_key, expected_sha256=manifest_sha, immutable=True
    )

    art_version: str | None = None
    mf_version: str | None = None
    lock_mode = "LOCKED"
    retain_until = utc_now_iso()
    immutable_ids: list[str] = [art_obj.remote_key, mf_obj.remote_key]
    if isinstance(offhost_target, S3RemoteBackupTarget):
        art_rec = offhost_target.get_record(art_key)
        mf_rec = offhost_target.get_record(mf_key)
        art_version = art_rec.version_id
        mf_version = mf_rec.version_id
        lock_mode = art_rec.object_lock_mode or offhost_target.config.object_lock_mode
        retain_until = art_rec.retain_until_utc or retain_until
        immutable_ids = [
            f"{art_rec.remote_key}@v={art_rec.version_id or 'none'}",
            f"{mf_rec.remote_key}@v={mf_rec.version_id or 'none'}",
        ]

    if monitoring_store is not None:
        now_iso = utc_now_iso()
        monitoring_store.record_job_execution(
            run_id=f"rep-{res.backup_id}",
            job_name="remote-ledger-replication",
            job_type="coordinated_backup",
            slot_key=now_iso,
            status="succeeded",
            started_at_utc=now_iso,
            completed_at_utc=now_iso,
            duration_seconds=0.0,
            size_bytes=res.ciphertext_size_bytes,
            backup_id=res.backup_id,
            details={
                "verified": True,
                "ledger_backup_id": res.backup_id,
                "uploaded_keys": [art_key, mf_key],
                "checkpoint_count": res.checkpoint_count,
                "immutable_object_ids": immutable_ids,
            },
        )

    return RemoteLedgerReplicationResult(
        backup_id=res.backup_id,
        manifest_remote_key=mf_key,
        artifact_remote_key=art_key,
        manifest_version_id=mf_version,
        artifact_version_id=art_version,
        object_lock_mode=lock_mode,
        retain_until_utc=retain_until,
        checkpoint_count=res.checkpoint_count,
        min_sequence=manifest_doc.get("min_sequence"),
        max_sequence=manifest_doc.get("max_sequence"),
        trusted_key_ids=res.trusted_key_ids,
        ciphertext_sha256=res.ciphertext_sha256,
        size_bytes=res.ciphertext_size_bytes,
        immutable_object_ids=tuple(immutable_ids),
    )


def verify_remote_ledger_replication(
    *,
    offhost_target: OffHostBackupTarget,
    manifest_remote_key: str,
    ledger_private_key: x25519.X25519PrivateKey,
) -> LedgerVerificationResult:
    """Download remote ledger archive and verify decryption, signatures, trusted keys, and chain."""
    meta = offhost_target.get_metadata(manifest_remote_key)
    tmp_dir = Path(tempfile.mkdtemp(prefix=".p072-remote-ledger-ver-"))
    try:
        local_mf = tmp_dir / Path(manifest_remote_key).name
        offhost_target.download_artifact(manifest_remote_key, local_mf, expected_sha256=meta.sha256)
        doc = json.loads(local_mf.read_text(encoding="utf-8"))
        art_name = str(doc["artifact_filename"])
        if "/" in art_name or "\\" in art_name or Path(art_name).name != art_name:
            raise LedgerBackupError("Unsafe artifact_filename in remote ledger manifest")
        art_key = f"ledger/{art_name}"
        local_art = tmp_dir / art_name
        offhost_target.download_artifact(
            art_key, local_art, expected_sha256=str(doc["ciphertext_sha256"])
        )
        return verify_ledger_backup(local_mf, private_key=ledger_private_key)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def list_remote_coordinated_backups(
    offhost_target: S3RemoteBackupTarget | OffHostBackupTarget,
    *,
    prefix: str = "coordination/",
) -> list[RemoteCoordinatedInventoryItem]:
    """Download and index coordinated backup manifests + WORM lock state from remote storage."""
    items: list[RemoteCoordinatedInventoryItem] = []
    objs = [o for o in offhost_target.list_objects(prefix) if o.remote_key.endswith(".coord.json")]
    tmp_dir = Path(tempfile.mkdtemp(prefix=".p072-remote-inv-"))
    try:
        for idx, obj in enumerate(objs):
            local_coord = tmp_dir / f"coord-{idx}.coord.json"
            offhost_target.download_artifact(obj.remote_key, local_coord, expected_sha256=obj.sha256)
            doc = json.loads(local_coord.read_text(encoding="utf-8"))
            pg_sec = doc["postgres"]
            lg_sec = doc["ledger"]
            lg_art_key = f"ledger/{lg_sec['artifact_filename']}"

            lg_immutable = False
            lg_mode: str | None = None
            lg_retain: str | None = None
            lg_ver: str | None = None
            if isinstance(offhost_target, S3RemoteBackupTarget):
                rec = offhost_target.get_record(lg_art_key)
                lg_immutable = rec.immutable
                lg_mode = rec.object_lock_mode
                lg_retain = rec.retain_until_utc
                lg_ver = rec.version_id
            else:
                meta = offhost_target.get_metadata(lg_art_key)
                lg_immutable = meta.immutable

            items.append(
                RemoteCoordinatedInventoryItem(
                    coordination_id=str(doc["coordination_id"]),
                    created_at_utc=str(doc["created_at_utc"]),
                    coordination_remote_key=obj.remote_key,
                    postgres_backup_id=str(pg_sec["backup_id"]),
                    postgres_artifact_key=f"postgres/{pg_sec['artifact_filename']}",
                    postgres_manifest_key=f"postgres/{pg_sec['manifest_filename']}",
                    ledger_backup_id=str(lg_sec["backup_id"]),
                    ledger_artifact_key=lg_art_key,
                    ledger_manifest_key=f"ledger/{lg_sec['manifest_filename']}",
                    pair_digest_sha256=str(doc["pair_digest_sha256"]),
                    ledger_immutable=lg_immutable,
                    ledger_lock_mode=lg_mode,
                    ledger_retain_until_utc=lg_retain,
                    ledger_version_id=lg_ver,
                )
            )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    items.sort(key=lambda i: i.created_at_utc, reverse=True)
    return items


def _stage_remote_coordinated_pair(
    *,
    offhost_target: OffHostBackupTarget,
    coordination_remote_key: str,
    staging_store: LocalEncryptedStagingStore,
) -> Path:
    coord_meta = offhost_target.get_metadata(coordination_remote_key)
    coord_filename = Path(coordination_remote_key).name
    local_coord = staging_store.coordination_dir() / coord_filename
    offhost_target.download_artifact(
        coordination_remote_key, local_coord, expected_sha256=coord_meta.sha256
    )
    doc = json.loads(local_coord.read_text(encoding="utf-8"))
    pg_sec = doc["postgres"]
    lg_sec = doc["ledger"]

    for fname in (
        pg_sec["manifest_filename"],
        pg_sec["artifact_filename"],
        lg_sec["manifest_filename"],
        lg_sec["artifact_filename"],
    ):
        if "/" in str(fname) or "\\" in str(fname) or Path(str(fname)).name != str(fname):
            raise RemoteStorageError(f"Unsafe remote manifest filename: {fname!r}")

    offhost_target.download_artifact(
        f"postgres/{pg_sec['manifest_filename']}",
        staging_store.postgres_dir() / str(pg_sec["manifest_filename"]),
        expected_sha256=str(pg_sec["manifest_sha256"]),
    )
    offhost_target.download_artifact(
        f"postgres/{pg_sec['artifact_filename']}",
        staging_store.postgres_dir() / str(pg_sec["artifact_filename"]),
        expected_sha256=str(pg_sec["ciphertext_sha256"]),
    )
    offhost_target.download_artifact(
        f"ledger/{lg_sec['manifest_filename']}",
        staging_store.ledger_dir() / str(lg_sec["manifest_filename"]),
        expected_sha256=str(lg_sec["manifest_sha256"]),
    )
    offhost_target.download_artifact(
        f"ledger/{lg_sec['artifact_filename']}",
        staging_store.ledger_dir() / str(lg_sec["artifact_filename"]),
        expected_sha256=str(lg_sec["ciphertext_sha256"]),
    )
    return local_coord


def verify_remote_coordinated_backup(
    *,
    offhost_target: OffHostBackupTarget,
    coordination_remote_key: str,
    postgres_private_key: x25519.X25519PrivateKey | None = None,
    ledger_private_key: x25519.X25519PrivateKey | None = None,
) -> CoordinatedVerificationResult:
    """Download coordinated backup pair into isolated temp dir and verify cryptographic integrity."""
    tmp_dir = Path(tempfile.mkdtemp(prefix=".p072-remote-coord-ver-"))
    try:
        staging = LocalEncryptedStagingStore(tmp_dir / "staging")
        local_coord = _stage_remote_coordinated_pair(
            offhost_target=offhost_target,
            coordination_remote_key=coordination_remote_key,
            staging_store=staging,
        )
        return verify_coordinated_backup(
            coordination_manifest_path=local_coord,
            postgres_dir=staging.postgres_dir(),
            ledger_dir=staging.ledger_dir(),
            postgres_private_key=postgres_private_key,
            ledger_private_key=ledger_private_key,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def recover_coordinated_backup_from_remote(
    *,
    offhost_target: OffHostBackupTarget,
    coordination_remote_key: str,
    isolated_staging_dir: Path,
    postgres_private_key: x25519.X25519PrivateKey,
    ledger_private_key: x25519.X25519PrivateKey,
    database_url: str,
    ledger_restore_dir: Path,
    checkpoint_signing_key_file: Path,
    checkpoint_signing_password: str,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    allow_non_disposable_restore: bool | str | None = None,
    pg_restore_path: Path | None = None,
    alembic_ini_path: Path | None = None,
) -> CoordinatedRecoveryResult:
    """Download remote coordinated pair into an empty isolated staging dir and perform full DR recovery."""
    if isolated_staging_dir.is_symlink():
        raise RemoteStorageError("Isolated recovery staging directory must not be a symbolic link")
    if isolated_staging_dir.exists():
        if not isolated_staging_dir.is_dir() or any(isolated_staging_dir.iterdir()):
            raise RemoteStorageError("Isolated recovery staging directory must be new or empty")
    staging = LocalEncryptedStagingStore(isolated_staging_dir)
    local_coord = _stage_remote_coordinated_pair(
        offhost_target=offhost_target,
        coordination_remote_key=coordination_remote_key,
        staging_store=staging,
    )
    return restore_coordinated_backup(
        coordination_manifest_path=local_coord,
        postgres_dir=staging.postgres_dir(),
        ledger_dir=staging.ledger_dir(),
        postgres_private_key=postgres_private_key,
        ledger_private_key=ledger_private_key,
        database_url=database_url,
        ledger_restore_dir=ledger_restore_dir,
        checkpoint_signing_key_file=checkpoint_signing_key_file,
        checkpoint_signing_password=checkpoint_signing_password,
        target_mode=target_mode,
        container_host=container_host,
        container_port=container_port,
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
        allow_non_disposable_restore=allow_non_disposable_restore,
        pg_restore_path=pg_restore_path,
        alembic_ini_path=alembic_ini_path,
    )
