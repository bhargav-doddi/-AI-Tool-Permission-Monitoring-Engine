"""Strict Host-header validation and trusted reverse-proxy ASGI middleware."""
from __future__ import annotations

from collections.abc import Sequence
import ipaddress
import json
import logging
import re

logger = logging.getLogger("permission_monitor.api.proxy")

TrustedNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_FORWARDED_HEADER_NAMES = frozenset({
    b"forwarded",
    b"x-forwarded-for",
    b"x-forwarded-proto",
    b"x-forwarded-host",
    b"x-forwarded-port",
    b"x-real-ip",
})
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BASELINE_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (
        b"content-security-policy",
        (
            b"default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
            b"form-action 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:"
        ),
    ),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"x-permitted-cross-domain-policies", b"none"),
)


def parse_trusted_proxy_networks(entries: Sequence[str]) -> tuple[TrustedNetwork, ...]:
    """Validate explicit trusted proxy IP addresses or CIDRs, rejecting wildcards and all-network ranges."""
    networks: list[TrustedNetwork] = []
    for raw in entries:
        item = raw.strip()
        if not item:
            raise ValueError("P072_TRUSTED_PROXY_IPS must not contain empty entries")
        if "*" in item:
            raise ValueError("P072_TRUSTED_PROXY_IPS cannot use wildcard entries")
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"Invalid trusted proxy network: {item!r}") from None
        if network.prefixlen == 0:
            raise ValueError("P072_TRUSTED_PROXY_IPS cannot trust all networks (/0)")
        if network.is_unspecified or network.is_multicast:
            raise ValueError("P072_TRUSTED_PROXY_IPS cannot include unspecified or multicast addresses")
        is_local_range = network.is_private or network.is_loopback or network.is_link_local
        if not is_local_range:
            min_prefix = 16 if network.version == 4 else 48
            if network.prefixlen < min_prefix:
                raise ValueError("Trusted public proxy CIDR range is too broad")
        networks.append(network)
    return tuple(networks)


def _normalize_host_entry(raw_host: str, *, allow_port: bool) -> str:
    candidate = raw_host.strip().lower()
    if (
        not candidate
        or any(ch.isspace() for ch in candidate)
        or any(ch in candidate for ch in ("/", "\\", "@", "?", "#", "*"))
    ):
        raise ValueError("Invalid host entry")
    host_only = candidate
    if candidate.startswith("["):
        closing = candidate.find("]")
        if closing <= 1:
            raise ValueError("Invalid IPv6 host entry")
        inner = candidate[1:closing]
        rest = candidate[closing + 1:]
        if rest:
            if not allow_port or not rest.startswith(":"):
                raise ValueError("Unexpected characters after IPv6 host")
            port_text = rest[1:]
            if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
                raise ValueError("Invalid port in host header")
        try:
            host_only = str(ipaddress.ip_address(inner))
        except ValueError:
            raise ValueError("Invalid IPv6 host address") from None
    elif ":" in candidate:
        if not allow_port:
            raise ValueError("Allowed host entries must not include ports or schemes")
        parts = candidate.split(":", 1)
        host_only, port_text = parts[0], parts[1]
        if not host_only or not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            raise ValueError("Invalid host:port header")
    else:
        host_only = candidate

    if not host_only:
        raise ValueError("Empty hostname")
    try:
        return str(ipaddress.ip_address(host_only))
    except ValueError:
        pass
    if host_only.endswith(".") or len(host_only) > 253:
        raise ValueError("Invalid DNS hostname")
    labels = host_only.split(".")
    if not all(_DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError("Invalid DNS hostname characters")
    return host_only


def validate_allowed_hosts(entries: Sequence[str]) -> tuple[str, ...]:
    """Validate explicit allowed Host header hostnames without wildcards or schemes."""
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in entries:
        item = raw.strip()
        if not item:
            raise ValueError("P072_ALLOWED_HOSTS must not contain empty entries")
        if "*" in item:
            raise ValueError("P072_ALLOWED_HOSTS cannot use wildcard hosts")
        host = _normalize_host_entry(item, allow_port=False)
        if host not in seen:
            seen.add(host)
            normalized.append(host)
    return tuple(normalized)


def _parse_ip_address(raw_value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(raw_value.strip())
    except ValueError:
        return None


def _parse_forwarded_for_hop(raw_hop: str) -> IPAddress:
    candidate = raw_hop.strip()
    if candidate.startswith('"') and candidate.endswith('"') and len(candidate) >= 2:
        candidate = candidate[1:-1].strip()
    if candidate.startswith("["):
        closing = candidate.find("]")
        if closing <= 1:
            raise ValueError("Invalid bracketed forwarded IP")
        inner = candidate[1:closing]
        rest = candidate[closing + 1:]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit() or not 1 <= int(rest[1:]) <= 65535:
                raise ValueError("Invalid port in forwarded IP")
        candidate = inner
    elif candidate.count(":") == 1:
        host_part, port_part = candidate.split(":", 1)
        if port_part.isdigit() and 1 <= int(port_part) <= 65535:
            candidate = host_part
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        raise ValueError("Invalid forwarded client IP address") from None


def _parse_rfc7239_forwarded(values: Sequence[str]) -> tuple[list[IPAddress], str | None, str | None]:
    """Parse RFC 7239 Forwarded header elements cleanly without trusting malformed/obfuscated values."""
    hops: list[IPAddress] = []
    proto_val: str | None = None
    host_val: str | None = None

    for header_val in values:
        for element in header_val.split(","):
            part = element.strip()
            if not part:
                raise ValueError("Empty Forwarded element")
            for param in part.split(";"):
                kv = param.strip()
                if not kv:
                    continue
                if "=" not in kv:
                    raise ValueError("Malformed Forwarded parameter")
                key, raw_val = kv.split("=", 1)
                key_l = key.strip().lower()
                val = raw_val.strip()
                if val.startswith('"') and val.endswith('"') and len(val) >= 2:
                    val = val[1:-1].strip()
                if not val:
                    raise ValueError("Empty Forwarded parameter value")
                if key_l == "for":
                    hops.append(_parse_forwarded_for_hop(val))
                elif key_l == "proto":
                    p = val.lower()
                    if p not in {"http", "https"}:
                        raise ValueError("Unsupported Forwarded proto")
                    if proto_val is not None and proto_val != p:
                        raise ValueError("Conflicting Forwarded proto values")
                    proto_val = p
                elif key_l == "host":
                    normalized_host = _normalize_host_entry(val, allow_port=True)
                    if host_val is not None and host_val != normalized_host:
                        raise ValueError("Conflicting Forwarded host values")
                    host_val = normalized_host
    return hops, proto_val, host_val


def _resolve_rightmost_untrusted_ip(hops: Sequence[IPAddress], trusted_networks: tuple[TrustedNetwork, ...]) -> str:
    if not hops:
        raise ValueError("Empty forwarded hop list")
    for ip_obj in reversed(hops):
        if not any(ip_obj in net for net in trusted_networks):
            return str(ip_obj)
    return str(hops[0])


class TrustedProxyAndHostMiddleware:
    """Enforce strict Host allowlisting and resolve forwarded headers only from explicit trusted proxies."""

    def __init__(
        self,
        app,
        *,
        trusted_proxy_networks: tuple[TrustedNetwork, ...],
        allowed_hosts: tuple[str, ...],
    ) -> None:
        self.app = app
        self.trusted_proxy_networks = trusted_proxy_networks
        self.allowed_hosts = frozenset(allowed_hosts)

    @staticmethod
    async def _send_error(send, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            *_BASELINE_SECURITY_HEADERS,
        ]
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = scope.get("headers") or []
        host_headers = [val for name, val in headers if name.lower() == b"host"]
        if len(host_headers) != 1:
            logger.warning("Rejected HTTP request with missing or duplicate Host header")
            await self._send_error(send, 400, "Invalid host header")
            return
        try:
            request_hostname = _normalize_host_entry(
                host_headers[0].decode("latin-1"),
                allow_port=True,
            )
        except (UnicodeDecodeError, ValueError):
            logger.warning("Rejected HTTP request with malformed Host header")
            await self._send_error(send, 400, "Invalid host header")
            return

        if self.allowed_hosts and request_hostname not in self.allowed_hosts:
            logger.warning("Rejected HTTP request with untrusted Host header")
            await self._send_error(send, 400, "Invalid host header")
            return

        forwarded_values: dict[bytes, list[str]] = {}
        for name, raw_val in headers:
            lower = name.lower()
            if lower in _FORWARDED_HEADER_NAMES:
                try:
                    decoded_val = raw_val.decode("latin-1")
                except UnicodeDecodeError:
                    await self._send_error(send, 400, "Invalid forwarded headers")
                    return
                forwarded_values.setdefault(lower, []).append(decoded_val)

        client = scope.get("client")
        peer_host = client[0] if client else None
        peer_port = int(client[1]) if client and len(client) > 1 and client[1] is not None else 0
        peer_ip = _parse_ip_address(peer_host) if peer_host else None
        is_trusted_proxy = (
            bool(self.trusted_proxy_networks)
            and peer_ip is not None
            and any(peer_ip in network for network in self.trusted_proxy_networks)
        )

        if not forwarded_values:
            await self.app(scope, receive, send)
            return

        if not is_trusted_proxy:
            logger.warning("Rejected forwarded headers from untrusted client peer")
            await self._send_error(send, 400, "Forwarded headers are not allowed from untrusted clients")
            return

        try:
            resolved_scheme, resolved_client_ip = self._resolve_trusted_forwarded_values(
                forwarded_values=forwarded_values,
                request_hostname=request_hostname,
            )
        except ValueError:
            logger.warning("Rejected malformed or conflicting forwarded headers from proxy")
            await self._send_error(send, 400, "Invalid forwarded headers")
            return

        new_scope = dict(scope)
        if resolved_scheme is not None:
            new_scope["scheme"] = resolved_scheme
        if resolved_client_ip is not None:
            new_scope["client"] = (resolved_client_ip, peer_port)
        await self.app(new_scope, receive, send)

    def _resolve_trusted_forwarded_values(
        self,
        *,
        forwarded_values: dict[bytes, list[str]],
        request_hostname: str,
    ) -> tuple[str | None, str | None]:
        # Validate X-Forwarded-Host if non-empty
        for raw_xf_host in forwarded_values.get(b"x-forwarded-host", ()):
            cleaned = raw_xf_host.strip()
            if not cleaned:
                continue
            if "," in cleaned or _normalize_host_entry(cleaned, allow_port=True) != request_hostname:
                raise ValueError("Mismatched X-Forwarded-Host")

        # Validate X-Forwarded-Proto
        xf_proto: str | None = None
        for raw_proto_hdr in forwarded_values.get(b"x-forwarded-proto", ()):
            for part in raw_proto_hdr.split(","):
                proto = part.strip().lower()
                if not proto:
                    continue
                if proto not in {"http", "https"}:
                    raise ValueError("Invalid X-Forwarded-Proto")
                if xf_proto is not None and xf_proto != proto:
                    raise ValueError("Conflicting X-Forwarded-Proto")
                xf_proto = proto

        # Validate Forwarded (RFC 7239)
        fwd_hops: list[IPAddress] = []
        fwd_proto: str | None = None
        if b"forwarded" in forwarded_values:
            non_empty_fwd = [val for val in forwarded_values[b"forwarded"] if val.strip()]
            if non_empty_fwd:
                fwd_hops, fwd_proto, fwd_host = _parse_rfc7239_forwarded(non_empty_fwd)
                if fwd_host is not None and fwd_host != request_hostname:
                    raise ValueError("Mismatched Forwarded host")

        if xf_proto is not None and fwd_proto is not None and xf_proto != fwd_proto:
            raise ValueError("Conflicting forwarded scheme headers")
        effective_scheme = xf_proto or fwd_proto

        # Validate X-Forwarded-For right-to-left skipping trusted proxies
        xff_hops: list[IPAddress] = []
        for raw_xff in forwarded_values.get(b"x-forwarded-for", ()):
            if not raw_xff.strip():
                continue
            for hop in raw_xff.split(","):
                if not hop.strip():
                    raise ValueError("Empty hop in X-Forwarded-For")
                xff_hops.append(_parse_forwarded_for_hop(hop))

        resolved_ip: str | None = None
        if xff_hops:
            resolved_ip = _resolve_rightmost_untrusted_ip(xff_hops, self.trusted_proxy_networks)
        if fwd_hops:
            fwd_resolved_ip = _resolve_rightmost_untrusted_ip(fwd_hops, self.trusted_proxy_networks)
            if resolved_ip is not None and resolved_ip != fwd_resolved_ip:
                raise ValueError("Conflicting X-Forwarded-For and Forwarded client IPs")
            resolved_ip = fwd_resolved_ip

        for raw_real_ip in forwarded_values.get(b"x-real-ip", ()):
            cleaned_real = raw_real_ip.strip()
            if not cleaned_real:
                continue
            real_ip_obj = _parse_ip_address(cleaned_real)
            if real_ip_obj is None:
                raise ValueError("Invalid X-Real-IP")
            real_ip_str = str(real_ip_obj)
            if resolved_ip is not None and resolved_ip != real_ip_str:
                raise ValueError("Conflicting X-Real-IP and X-Forwarded-For")
            resolved_ip = real_ip_str

        return effective_scheme, resolved_ip
