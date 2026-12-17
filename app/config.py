from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit



EGRESS_PROXY_URL = os.environ.get("EGRESS_PROXY_URL", "http://egress:3128").rstrip("/")
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".").lower()
    if not candidate:
        raise ValueError("empty domain")
    try:
        domain = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid domain") from exc
    if len(domain) > 253 or "." not in domain:
        raise ValueError("a public fully-qualified domain is required")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("a domain name is required instead of an IP address")
    labels = domain.split(".")
    if any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError("invalid domain label")
    return domain


def _required(name: str, minimum_length: int = 1) -> str:
    value = os.environ.get(name, "").strip()
    if len(value) < minimum_length:
        raise RuntimeError(f"{name} must contain at least {minimum_length} characters")
    return value


def _positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a positive integer") from exc
    if value < 1:
        raise RuntimeError(f"{name} must be a positive integer")
    return value


def _bounded_int(name: str, default: int, maximum: int) -> int:
    value = _positive_int(name, default)
    if value > maximum:
        raise RuntimeError(f"{name} must not exceed {maximum}")
    return value


def _egress_proxy_url() -> str:
    value = os.environ.get("EGRESS_PROXY_URL", EGRESS_PROXY_URL).strip()
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme == "http"
            and parsed.hostname
            and parsed.port == 3128
            and parsed.username is None
            and parsed.password is None
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        valid = False
    if not valid:
        raise RuntimeError("EGRESS_PROXY_URL must be an HTTP proxy on port 3128")
    return value.rstrip("/")

def _boolean(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise RuntimeError(f"{name} must be a boolean value")


@dataclass(frozen=True)
class Settings:
    zap_api_key: str
    zap_api_url: str
    zap_proxy_url: str
    target_timeout_seconds: int
    passive_scan_timeout_seconds: int
    dns_timeout_seconds: int
    max_response_bytes: int
    nvd_api_key: str | None
    cve_cache_path: str
    github_token: str | None
    enable_projectdiscovery_httpx: bool
    fingerprint_tool_timeout_seconds: int

    @classmethod
    def from_env(cls) -> "Settings":
        zap_api_key = _required("ZAP_API_KEY", 32)
        _egress_proxy_url()
        if os.environ.get("ZAP_EGRESS_ISOLATION", "").strip().lower() != "proxy_only":
            raise RuntimeError("ZAP_EGRESS_ISOLATION=proxy_only is required; run with the isolated Docker Compose network")

        return cls(
            zap_api_key=zap_api_key,
            zap_api_url=os.environ.get("ZAP_API_URL", "http://127.0.0.1:8080").rstrip("/"),
            zap_proxy_url=os.environ.get("ZAP_PROXY_URL", "http://127.0.0.1:8080").rstrip("/"),
            target_timeout_seconds=_bounded_int("TARGET_TIMEOUT_SECONDS", 30, 120),
            passive_scan_timeout_seconds=_bounded_int("PASSIVE_SCAN_TIMEOUT_SECONDS", 45, 300),
            dns_timeout_seconds=_bounded_int("DNS_TIMEOUT_SECONDS", 5, 30),
            max_response_bytes=_bounded_int("MAX_RESPONSE_BYTES", 2_000_000, 8_388_608),
            nvd_api_key=os.environ.get("NVD_API_KEY", "").strip() or None,
            cve_cache_path=os.environ.get("CVE_CACHE_PATH", "/var/lib/scanner/cve-cache.sqlite3"),
            github_token=os.environ.get("GITHUB_TOKEN", "").strip() or None,
            enable_projectdiscovery_httpx=_boolean("ENABLE_PROJECTDISCOVERY_HTTPX", True),
            fingerprint_tool_timeout_seconds=_bounded_int("FINGERPRINT_TOOL_TIMEOUT_SECONDS", 15, 60),
        )
    
