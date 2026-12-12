import ipaddress
import re
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import anyio
import httpcore._backends.anyio
import httpx
from sqlalchemy import event
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.db.models import UpstreamTarget
from app.security.rules.ssrf import is_non_public_ip as _is_non_public_ip

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_HOST_RE = re.compile(r"^[a-z0-9.-]+(?::\d{1,5})?$")
_NUMERIC_IP_OBFUSCATION_RE = re.compile(r"^(?:0x[0-9a-f]+|0b[01]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$")

_RESERVED_SLUGS = {
    "all",
    "api",
    "dashboard",
    "docs",
    "health",
    "media",
    "openapi",
    "redoc",
    "static",
    "t",
}

_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.azure.com",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
}

_WILDCARD_OR_LOCAL_SUFFIXES = (
    "localhost",
    "local",
    "internal",
    "localdomain",
    "home",
    "lan",
    "arpa",
    "nip.io",
    "sslip.io",
    "xip.io",
    "localtest.me",
    "lvh.me",
)

_SELF_HOST_ALIASES = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "gateway"}

_VALID_WAF_OVERRIDES = {"MONITOR_ONLY", "ACTIVE_BLOCKING"}


@dataclass(frozen=True)
class ResolvedTarget:
    slug: str
    name: str
    base_url: str
    match_host: str | None = None
    enabled: bool = True
    is_default: bool = False
    waf_mode_override: str | None = None
    # None means inherit Settings.schema_validation_enabled (legacy .env default behavior)
    schema_validation_enabled: bool | None = None
    is_env_default: bool = False


@dataclass(frozen=True)
class TargetSnapshot:
    targets: tuple[ResolvedTarget, ...]
    by_slug: dict[str, ResolvedTarget]
    by_host: dict[str, ResolvedTarget]
    default_target: ResolvedTarget | None
    by_host_portless: dict[str, ResolvedTarget] = field(default_factory=dict)


# shortcut: process-local target table cache (5s TTL); matches _WAF_MODE_CACHE for single-worker uvicorn
_TARGETS_CACHE: dict[int, tuple[TargetSnapshot, float]] = {}
_TARGETS_CACHE_TTL: float = 5.0
_TARGETS_CACHE_VERSION: int = 0
_TARGETS_LOCK = threading.Lock()

# Pooled pinned AsyncClient cache for DB-registered targets (30s TTL)
_PINNED_CLIENT_POOL: OrderedDict[
    tuple[str, tuple[str, ...], int, int], tuple[httpx.AsyncClient, float]
] = OrderedDict()
_PINNED_CLIENT_POOL_TTL: float = 30.0
_PINNED_CLIENT_POOL_MAX: int = 64
_RETIRED_PINNED_CLIENTS: list[httpx.AsyncClient] = []
_PINNED_POOL_LOCK = threading.Lock()


def get_targets_cache_version() -> int:
    """Returns monotonically increasing version incremented whenever targets change."""
    with _TARGETS_LOCK:
        return _TARGETS_CACHE_VERSION


def invalidate_targets_cache() -> None:
    """Clears cached UpstreamTarget snapshots and retires pooled pinned HTTP clients."""
    global _TARGETS_CACHE_VERSION
    with _TARGETS_LOCK:
        _TARGETS_CACHE.clear()
        _TARGETS_CACHE_VERSION += 1
    with _PINNED_POOL_LOCK:
        for client, _ in _PINNED_CLIENT_POOL.values():
            _RETIRED_PINNED_CLIENTS.append(client)
        _PINNED_CLIENT_POOL.clear()


@event.listens_for(UpstreamTarget, "after_insert")
@event.listens_for(UpstreamTarget, "after_update")
@event.listens_for(UpstreamTarget, "after_delete")
def _auto_invalidate_targets_cache(_mapper: Any, _connection: Any, _target: Any) -> None:
    invalidate_targets_cache()


def validate_target_slug(raw_slug: str) -> str:
    """Validates and normalizes a target URL slug."""
    slug = (raw_slug or "").strip().lower()
    if not slug or not _SLUG_RE.match(slug):
        raise ValueError(
            "Slug must be 1-63 lowercase characters using a-z, 0-9, '-' or '_', starting with alphanumeric."
        )
    if slug in _RESERVED_SLUGS:
        raise ValueError(f"Slug '{slug}' is reserved by the Gateway.")
    return slug


def validate_default_target_url(settings: Settings) -> tuple[str, tuple[str, ...]]:
    """Validate configured default TARGET_API_URL at startup (fix-001 #10)."""
    return resolve_and_validate_target_url(
        settings.target_api_url,
        gateway_port=settings.app_port,
        allowed_internal_hosts=settings.allowed_internal_target_hosts,
        fail_on_dns_error=True,
    )


def _is_allowlisted_internal_target(
    host_lower: str,
    effective_port: int,
    allowed_internal_hosts: Iterable[str] | None,
) -> bool:
    if not allowed_internal_hosts:
        return False
    host_port = f"{host_lower}:{effective_port}"
    bracket_host_port = f"[{host_lower}]:{effective_port}" if ":" in host_lower else host_port
    for entry in allowed_internal_hosts:
        cleaned = (entry or "").strip().lower().rstrip(".")
        if not cleaned:
            continue
        if cleaned in (host_lower, host_port, bracket_host_port, f"[{host_lower}]"):
            return True
    return False


def is_configured_default_upstream(raw_url: str, settings: Settings) -> bool:
    """Returns True when raw_url shares the exact scheme and netloc of Settings.target_api_url."""
    try:
        cand = urlsplit((raw_url or "").strip())
        default = urlsplit((settings.target_api_url or "").strip())
    except ValueError:
        return False
    return bool(
        cand.scheme
        and cand.netloc
        and cand.scheme.lower() == default.scheme.lower()
        and cand.netloc.lower() == default.netloc.lower()
    )


def _validate_resolved_ip_str(
    raw_addr: str,
    host_label: str,
    effective_port: int,
    gateway_port: int,
    allowlisted: bool,
) -> None:
    if raw_addr.lower() in _BLOCKED_METADATA_HOSTS:
        raise ValueError("Upstream host resolved to a forbidden cloud metadata endpoint.")
    resolved_ip = ipaddress.ip_address(raw_addr)
    effective_resolved = getattr(resolved_ip, "ipv4_mapped", None) or resolved_ip
    if str(effective_resolved) in _BLOCKED_METADATA_HOSTS:
        raise ValueError("Upstream host resolved to a forbidden cloud metadata endpoint.")
    if effective_resolved.is_loopback and effective_port == int(gateway_port):
        raise ValueError(
            f"Upstream host '{host_label}' resolved back to the WAF Gateway loopback ({effective_port})."
        )
    if not allowlisted and _is_non_public_ip(resolved_ip):
        raise ValueError(
            f"Upstream host '{host_label}' resolved to forbidden non-public IP '{raw_addr}'."
        )


def resolve_and_validate_target_url(
    raw_url: str,
    gateway_port: int = 8000,
    allowed_internal_hosts: Iterable[str] | None = None,
    fail_on_dns_error: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Validates an upstream base URL and returns (normalized_url, validated_ip_tuple)."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("Base URL is required.")

    parsed = urlsplit(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("Base URL must start with http:// or https://.")
    if not parsed.hostname:
        raise ValueError("Base URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Base URL must not embed credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("Base URL must not include query parameters or fragments.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Base URL contains an invalid port.") from exc

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if effective_port < 1 or effective_port > 65535:
        raise ValueError("Base URL port must be between 1 and 65535.")

    host_lower = parsed.hostname.lower().rstrip(".")
    if not host_lower:
        raise ValueError("Base URL must include a valid hostname.")
    if host_lower in _BLOCKED_METADATA_HOSTS:
        raise ValueError("Cloud metadata endpoints are forbidden as upstream targets.")

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host_lower)
    except ValueError:
        # Reject integer, hex, octal, and inet_aton short-form IPv4 hosts (e.g. 2852039166, 0xa9fea9fe, 0177.0.0.1, 127.1)
        is_inet_aton = False
        try:
            socket.inet_aton(host_lower)
            is_inet_aton = True
        except OSError:
            is_inet_aton = False
        if _NUMERIC_IP_OBFUSCATION_RE.match(host_lower) or is_inet_aton:
            raise ValueError(f"Non-canonical numeric IP host '{host_lower}' is not permitted.")

    if ip_obj is not None:
        effective_ip = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
        if str(effective_ip) in _BLOCKED_METADATA_HOSTS:
            raise ValueError("Cloud metadata endpoints are forbidden as upstream targets.")
        if effective_ip.is_loopback and effective_port == int(gateway_port):
            raise ValueError(
                f"Cannot point upstream target back to the WAF Gateway itself ({host_lower}:{effective_port})."
            )

    if host_lower in _SELF_HOST_ALIASES and effective_port == int(gateway_port):
        raise ValueError(
            f"Cannot point upstream target back to the WAF Gateway itself ({host_lower}:{effective_port})."
        )

    allowlisted = _is_allowlisted_internal_target(host_lower, effective_port, allowed_internal_hosts)
    pinned_ips: list[str] = []

    if ip_obj is not None:
        if not allowlisted and _is_non_public_ip(ip_obj):
            raise ValueError(
                f"Private, loopback, or reserved IP '{host_lower}' is not permitted as an upstream target."
            )
        pinned_ips.append(str(ip_obj))
    else:
        if not allowlisted:
            if any(
                host_lower == sfx or host_lower.endswith(f".{sfx}")
                for sfx in _WILDCARD_OR_LOCAL_SUFFIXES
            ):
                raise ValueError(
                    f"Local or wildcard-DNS host '{host_lower}' is not permitted as an upstream target."
                )
            if "." not in host_lower:
                raise ValueError(
                    f"Internal single-label hostname '{host_lower}' is not permitted without explicit allowlist."
                )

        try:
            addrinfos = socket.getaddrinfo(host_lower, effective_port)
        except OSError as exc:
            if fail_on_dns_error and not allowlisted:
                raise ValueError(
                    f"Upstream host '{host_lower}' could not be DNS-resolved."
                ) from exc
            addrinfos = []

        for info in addrinfos:
            raw_addr = info[4][0].split("%", 1)[0]
            try:
                _validate_resolved_ip_str(
                    raw_addr, host_lower, effective_port, gateway_port, allowlisted
                )
            except ValueError as err:
                if "does not appear to be an IPv4 or IPv6" in str(err):
                    continue
                raise
            if raw_addr not in pinned_ips:
                pinned_ips.append(raw_addr)

        if fail_on_dns_error and not allowlisted and not pinned_ips:
            raise ValueError(f"Upstream host '{host_lower}' resolved to zero usable public IPs.")

    clean_path = (parsed.path or "").rstrip("/")
    netloc = f"[{host_lower}]" if ":" in host_lower else host_lower
    if port is not None:
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}{clean_path}", tuple(pinned_ips)


def validate_target_base_url(
    raw_url: str,
    gateway_port: int = 8000,
    allowed_internal_hosts: Iterable[str] | None = None,
    fail_on_dns_error: bool = False,
) -> str:
    """Validates an upstream base URL with SSRF, DNS-rebinding, and self-proxy loop protections."""
    clean_url, _ = resolve_and_validate_target_url(
        raw_url,
        gateway_port=gateway_port,
        allowed_internal_hosts=allowed_internal_hosts,
        fail_on_dns_error=fail_on_dns_error,
    )
    return clean_url


class UpstreamRebindBlockedError(httpx.ConnectError):
    """Raised when connect-time DNS rebinding or IP mismatch violates SSRF pinning."""


def verify_connect_time_resolution(
    host_lower: str,
    effective_port: int,
    pinned_ips: tuple[str, ...],
    allowlisted: bool,
    gateway_port: int,
) -> None:
    """Re-checks DNS immediately before TCP connect and fails closed if IPs drift or turn non-public."""
    try:
        ipaddress.ip_address(host_lower)
        return
    except ValueError:
        pass

    try:
        addrinfos = socket.getaddrinfo(host_lower, effective_port)
    except OSError as exc:
        if not allowlisted:
            raise UpstreamRebindBlockedError(
                f"DNS lookup failed at connect time for '{host_lower}'."
            ) from exc
        return

    connect_ips: set[str] = set()
    for info in addrinfos:
        raw_addr = info[4][0].split("%", 1)[0]
        try:
            _validate_resolved_ip_str(
                raw_addr, host_lower, effective_port, gateway_port, allowlisted
            )
        except ValueError as err:
            if "does not appear to be an IPv4 or IPv6" in str(err):
                continue
            raise UpstreamRebindBlockedError(str(err)) from err
        connect_ips.add(raw_addr)

    if pinned_ips and not allowlisted and (not connect_ips or not connect_ips.issubset(set(pinned_ips))):
        raise UpstreamRebindBlockedError(
            f"DNS rebinding detected for '{host_lower}': connect-time IPs {sorted(connect_ips)} "
            f"do not match validated IPs {list(pinned_ips)}."
        )


class _PinnedNetworkBackend(httpcore._backends.anyio.AnyIOBackend):
    """Pins TCP connections for the target hostname directly to validated IP(s) while preserving SNI/Host."""

    def __init__(
        self,
        expected_host: str,
        pinned_ips: tuple[str, ...],
        effective_port: int | None = None,
        allowlisted: bool = False,
        gateway_port: int = 8000,
        verify_rebind: bool = False,
    ) -> None:
        super().__init__()
        self._expected_host = expected_host.strip().lower().rstrip(".")
        self._pinned_ips = pinned_ips
        self._effective_port = effective_port
        self._allowlisted = allowlisted
        self._gateway_port = gateway_port
        self._verify_rebind = verify_rebind

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        host_norm = host.strip().lower().rstrip(".")
        if self._pinned_ips and host_norm == self._expected_host:
            if self._verify_rebind:
                await anyio.to_thread.run_sync(
                    verify_connect_time_resolution,
                    host_norm,
                    self._effective_port if self._effective_port is not None else port,
                    self._pinned_ips,
                    self._allowlisted,
                    self._gateway_port,
                )
            last_err: OSError | None = None
            for ip_addr in self._pinned_ips:
                try:
                    return await super().connect_tcp(
                        host=ip_addr,
                        port=port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except OSError as err:
                    last_err = err
            if last_err is not None:
                raise last_err
        return await super().connect_tcp(
            host=host,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class PinnedAsyncHTTPTransport(httpx.AsyncHTTPTransport):
    """Custom httpx transport that pins TCP IPs and rejects connect-time DNS rebinding on new sockets."""

    def __init__(
        self,
        expected_host: str,
        pinned_ips: tuple[str, ...],
        effective_port: int,
        allowlisted: bool = False,
        gateway_port: int = 8000,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._expected_host = expected_host.strip().lower().rstrip(".")
        self._pinned_ips = pinned_ips
        self._effective_port = effective_port
        self._allowlisted = allowlisted
        self._gateway_port = gateway_port
        if hasattr(self, "_pool") and hasattr(self._pool, "_network_backend"):
            self._pool._network_backend = _PinnedNetworkBackend(
                self._expected_host,
                self._pinned_ips,
                effective_port=self._effective_port,
                allowlisted=self._allowlisted,
                gateway_port=self._gateway_port,
                verify_rebind=True,
            )


def build_pinned_http_client(
    target_url: str,
    pinned_ips: tuple[str, ...],
    settings: Settings,
    timeout: httpx.Timeout | float,
    follow_redirects: bool = False,
    limits: httpx.Limits | None = None,
) -> httpx.AsyncClient:
    """Constructs an AsyncClient bound to PinnedAsyncHTTPTransport for TOCTOU-free forwarding/probing."""
    parsed = urlsplit(target_url)
    host_lower = (parsed.hostname or "").strip().lower().rstrip(".")
    scheme = (parsed.scheme or "http").lower()
    effective_port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    allowlisted = _is_allowlisted_internal_target(
        host_lower, effective_port, settings.allowed_internal_target_hosts
    )
    transport_kwargs: dict[str, Any] = {}
    if limits is not None:
        transport_kwargs["limits"] = limits
    transport = PinnedAsyncHTTPTransport(
        expected_host=host_lower,
        pinned_ips=pinned_ips,
        effective_port=effective_port,
        allowlisted=allowlisted,
        gateway_port=settings.app_port,
        **transport_kwargs,
    )
    return httpx.AsyncClient(
        transport=transport,
        timeout=timeout,
        follow_redirects=follow_redirects,
    )


async def get_pooled_pinned_http_client(
    target_base_url: str,
    settings: Settings,
    timeout: httpx.Timeout | float,
) -> tuple[str, httpx.AsyncClient]:
    """Returns a cached keep-alive pinned AsyncClient (30s TTL) or creates one after SSRF validation."""
    normalized_raw = (target_base_url or "").strip().rstrip("/")
    allow_tuple = tuple(settings.allowed_internal_target_hosts)
    resolver_id = id(socket.getaddrinfo)
    targets_ver = get_targets_cache_version()
    pool_key = (normalized_raw, allow_tuple, resolver_id, targets_ver)
    now = time.monotonic()

    with _PINNED_POOL_LOCK:
        entry = _PINNED_CLIENT_POOL.get(pool_key)
        if entry is not None:
            client, created_at = entry
            if (now - created_at) < _PINNED_CLIENT_POOL_TTL and not client.is_closed:
                _PINNED_CLIENT_POOL.move_to_end(pool_key)
                return normalized_raw, client
            _PINNED_CLIENT_POOL.pop(pool_key, None)
            _RETIRED_PINNED_CLIENTS.append(client)

    clean_base, pinned_ips = await anyio.to_thread.run_sync(
        resolve_and_validate_target_url,
        normalized_raw,
        settings.app_port,
        settings.allowed_internal_target_hosts,
        True,
    )
    client = build_pinned_http_client(
        target_url=clean_base,
        pinned_ips=pinned_ips,
        settings=settings,
        timeout=timeout,
        follow_redirects=False,
        limits=httpx.Limits(max_keepalive_connections=20, max_connections=100),
    )

    retired_batch: list[httpx.AsyncClient] = []
    with _PINNED_POOL_LOCK:
        existing = _PINNED_CLIENT_POOL.get(pool_key)
        if existing is not None and (time.monotonic() - existing[1]) < _PINNED_CLIENT_POOL_TTL and not existing[0].is_closed:
            retired_batch.append(client)
            client = existing[0]
        else:
            if len(_PINNED_CLIENT_POOL) >= _PINNED_CLIENT_POOL_MAX:
                _, (evicted, _) = _PINNED_CLIENT_POOL.popitem(last=False)
                _RETIRED_PINNED_CLIENTS.append(evicted)
            _PINNED_CLIENT_POOL[pool_key] = (client, time.monotonic())
            _PINNED_CLIENT_POOL.move_to_end(pool_key)
        if len(_RETIRED_PINNED_CLIENTS) > 16:
            retired_batch.extend(_RETIRED_PINNED_CLIENTS[:-16])
            del _RETIRED_PINNED_CLIENTS[:-16]

    for old in retired_batch:
        if not old.is_closed:
            await old.aclose()

    return clean_base, client


async def close_pinned_http_clients() -> None:
    """Closes all active and retired pooled pinned AsyncClients on shutdown or test cleanup."""
    to_close: list[httpx.AsyncClient] = []
    with _PINNED_POOL_LOCK:
        for client, _ in _PINNED_CLIENT_POOL.values():
            to_close.append(client)
        _PINNED_CLIENT_POOL.clear()
        to_close.extend(_RETIRED_PINNED_CLIENTS)
        _RETIRED_PINNED_CLIENTS.clear()
    for client in to_close:
        if not client.is_closed:
            await client.aclose()


def validate_match_host(raw_host: str | None) -> str | None:
    """Validates and normalizes optional Host-header routing domain (e.g. 'app.example.com' or 'app.local:8080')."""
    if raw_host is None:
        return None
    cleaned = raw_host.strip().lower()
    if not cleaned:
        return None
    if not _HOST_RE.match(cleaned):
        raise ValueError("match_host must be a valid hostname (optionally with :port).")

    if ":" in cleaned:
        host_part, port_part = cleaned.split(":", 1)
        try:
            port_num = int(port_part)
        except ValueError as exc:
            raise ValueError("match_host contains an invalid port.") from exc
        if port_num < 1 or port_num > 65535:
            raise ValueError("match_host port must be between 1 and 65535.")
    else:
        host_part, port_part = cleaned, None

    host_part = host_part.rstrip(".")
    if (
        not host_part
        or ".." in host_part
        or host_part.startswith("-")
        or host_part.endswith("-")
        or "." not in host_part
    ):
        raise ValueError("match_host must be a valid qualified domain name (e.g. 'app.example.com').")
    if host_part in _SELF_HOST_ALIASES or host_part.endswith(".localhost"):
        raise ValueError(f"match_host '{host_part}' is reserved and cannot be hijacked.")
    try:
        ipaddress.ip_address(host_part)
    except ValueError:
        pass
    else:
        raise ValueError("match_host cannot be a raw IP address.")

    if port_part in (None, "80", "443"):
        return host_part
    return f"{host_part}:{port_part}"


def validate_waf_mode_override(raw_mode: str | None) -> str | None:
    """Validates optional per-target WAF mode override (OFF is disallowed via Dashboard API)."""
    if raw_mode is None:
        return None
    cleaned = raw_mode.strip().upper()
    if not cleaned or cleaned in ("INHERIT", "GLOBAL", "DEFAULT"):
        return None
    if cleaned == "ACTIVE_BLOCK":
        cleaned = "ACTIVE_BLOCKING"
    if cleaned == "OFF":
        raise ValueError(
            "Per-target waf_mode_override='OFF' is disabled; configure global WAF_MODE on the gateway host if passthrough is needed."
        )
    if cleaned not in _VALID_WAF_OVERRIDES:
        raise ValueError(
            f"Invalid waf_mode_override '{raw_mode}'. Expected MONITOR_ONLY, ACTIVE_BLOCKING, or empty."
        )
    return cleaned


def _build_snapshot_from_rows(rows: list[UpstreamTarget]) -> TargetSnapshot:
    items: list[ResolvedTarget] = []
    by_slug: dict[str, ResolvedTarget] = {}
    by_host: dict[str, ResolvedTarget] = {}
    portless_candidates: dict[str, list[ResolvedTarget]] = {}
    default_target: ResolvedTarget | None = None

    for row in rows:
        item = ResolvedTarget(
            slug=row.slug,
            name=row.name,
            base_url=row.base_url.rstrip("/"),
            match_host=row.match_host.lower() if row.match_host else None,
            enabled=bool(row.enabled),
            is_default=bool(row.is_default),
            waf_mode_override=(
                None
                if (row.waf_mode_override or "").strip().upper() == "OFF"
                else row.waf_mode_override
            ),
            schema_validation_enabled=(
                None if row.schema_validation_enabled is None else bool(row.schema_validation_enabled)
            ),
        )
        items.append(item)
        by_slug[item.slug] = item
        if item.match_host:
            by_host[item.match_host] = item
            host_only = item.match_host.split(":", 1)[0]
            portless_candidates.setdefault(host_only, []).append(item)
        if item.enabled and item.is_default and default_target is None:
            default_target = item

    by_host_portless = {
        host_key: cands[0]
        for host_key, cands in portless_candidates.items()
        if len(cands) == 1
    }

    return TargetSnapshot(
        targets=tuple(items),
        by_slug=by_slug,
        by_host=by_host,
        default_target=default_target,
        by_host_portless=by_host_portless,
    )


def get_cached_target_snapshot(bind: Any) -> TargetSnapshot | None:
    """Non-blocking RAM lookup of the cached UpstreamTarget table."""
    cache_key = id(bind)
    now = time.monotonic()
    with _TARGETS_LOCK:
        cached = _TARGETS_CACHE.get(cache_key)
        if cached is not None and (now - cached[1]) < _TARGETS_CACHE_TTL:
            return cached[0]
    return None


def load_target_snapshot_sync(bind: Any) -> TargetSnapshot:
    """Loads UpstreamTarget rows from SQLite (intended to run off the asyncio loop on cache miss)."""
    cache_key = id(bind)
    now = time.monotonic()
    with _TARGETS_LOCK:
        cached = _TARGETS_CACHE.get(cache_key)
        if cached is not None and (now - cached[1]) < _TARGETS_CACHE_TTL:
            return cached[0]

    rows: list[UpstreamTarget] = []
    try:
        factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
        with factory() as db:
            rows = db.query(UpstreamTarget).order_by(UpstreamTarget.id.asc()).all()
    except Exception:
        rows = []

    snapshot = _build_snapshot_from_rows(rows)
    with _TARGETS_LOCK:
        _TARGETS_CACHE[cache_key] = (snapshot, time.monotonic())
    return snapshot


def build_env_fallback_target(settings: Settings) -> ResolvedTarget:
    """Returns the fallback target derived from Settings.target_api_url (.env)."""
    return ResolvedTarget(
        slug="default",
        name="Primary Upstream (.env)",
        base_url=settings.target_api_url.rstrip("/"),
        match_host=None,
        enabled=True,
        is_default=True,
        waf_mode_override=None,
        schema_validation_enabled=None,
        is_env_default=True,
    )


def resolve_target_from_snapshot(
    snapshot: TargetSnapshot,
    settings: Settings,
    explicit_slug: str | None = None,
    host_header: str | None = None,
) -> tuple[ResolvedTarget | None, int | None, str | None]:
    """Resolves the upstream target for an incoming request.

    Priority:
      1. Explicit path-prefix slug (/t/{slug}/...) -> 404 if unknown, 503 if disabled
      2. Host header match against registered UpstreamTarget.match_host (returns 503 if disabled)
      3. Enabled UpstreamTarget marked is_default=True
      4. Fallback to Settings.target_api_url (.env)
    """
    if explicit_slug is not None:
        slug_norm = explicit_slug.strip().lower()
        if slug_norm == "default" and "default" not in snapshot.by_slug:
            return (build_env_fallback_target(settings), None, None)
        found = snapshot.by_slug.get(slug_norm)
        if found is None:
            return (None, 404, f"Protected target '{slug_norm}' is not registered.")
        if not found.enabled:
            return (None, 503, f"Protected target '{slug_norm}' is currently disabled.")
        return (found, None, None)

    if host_header:
        host_clean = host_header.split(",")[0].strip().lower()
        if host_clean:
            matched = snapshot.by_host.get(host_clean)
            if matched is None and ":" in host_clean:
                host_only = host_clean.split(":", 1)[0].rstrip(".")
                matched = snapshot.by_host.get(host_only)
                if matched is None and host_clean.endswith((":80", ":443")):
                    matched = snapshot.by_host_portless.get(host_only)
            elif matched is None:
                matched = snapshot.by_host_portless.get(host_clean.rstrip("."))
            if matched is not None:
                if not matched.enabled:
                    return (None, 503, f"Protected target '{matched.slug}' is currently disabled.")
                return (matched, None, None)

    if snapshot.default_target is not None:
        return (snapshot.default_target, None, None)

    return (build_env_fallback_target(settings), None, None)
