"""Configuration, provenance, and fail-closed lab network validation."""

from __future__ import annotations

import hashlib
import importlib.metadata
import ipaddress
import json
import logging
import platform
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
LABELS = {
    "benign": "BENIGN",
    "port_scan": "PortScan",
    "http_burst": "HTTP_BURST",
    "syn_burst": "SYN_BURST",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def epoch(value: str) -> float:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Timestamp must include timezone")
    return dt.timestamp()


def identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value):
        raise ValueError("IDs must be 1-64 letters, digits, underscores or hyphens")
    return value


def bounded(value: float, minimum: float, maximum: float, name: str) -> float:
    import math

    if isinstance(value, bool) or not math.isfinite(value) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def validate_target(target: str, cfg: dict) -> str:
    address = ipaddress.IPv4Address(target)
    net = ipaddress.IPv4Network(cfg["lab"]["subnet"])
    if (
        not any(
            net.subnet_of(ipaddress.IPv4Network(block))
            for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
        or net.prefixlen < 24
        or address not in net
        or address in (net.network_address, net.broadcast_address)
        or str(address) != cfg["lab"]["victim_ip"]
    ):
        raise ValueError("Target must be the configured victim in a private lab /24 or smaller")
    return str(address)


def load_config(path: str | Path = ROOT / "config.yaml") -> dict[str, Any]:
    with Path(path).open() as source:
        cfg = yaml.safe_load(source)
    try:
        validate_target(cfg["lab"]["victim_ip"], cfg)
        gen = ipaddress.IPv4Address(cfg["lab"]["generator_ip"])
        net = ipaddress.IPv4Network(cfg["lab"]["subnet"])
        if gen not in net or gen in (net.network_address, net.broadcast_address):
            raise ValueError("Generator is outside usable lab addresses")
        if str(gen) == cfg["lab"]["victim_ip"]:
            raise ValueError("VM addresses must differ")
        for port in [cfg["http"]["port"], *cfg["traffic"]["scan_ports"]]:
            if not isinstance(port, int):
                raise ValueError("Ports must be integers")
            bounded(port, 1024, 65535, "unprivileged scenario port")
        if not 1 <= len(cfg["traffic"]["scan_ports"]) <= 32:
            raise ValueError("Configure 1-32 scan ports")
        paths = cfg["http"]["paths"]
        if (
            not paths
            or not isinstance(paths, list)
            or not set(paths) <= {"/", "/small", "/medium", "/health", "/file"}
        ):
            raise ValueError("Configure nonempty harmless built-in HTTP paths")
        for name, lo, hi in [
            ("duration", 4, 120),
            ("max_requests", 1, 500),
            ("max_connections", 1, 4),
            ("rate", 0.1, 20),
        ]:
            bounded(cfg["traffic"][name], lo, hi, name)
        for name in ("max_requests", "max_connections", "seed"):
            if type(cfg["traffic"][name]) is not int:
                raise ValueError(f"{name} must be an integer")
        bounded(cfg["capture"]["max_seconds"], 10, 180, "capture seconds")
        bounded(cfg["capture"]["max_mb"], 1, 64, "capture MB")
        bounded(cfg["experiment"]["cooldown"], 2, 120, "cooldown")
        bounded(cfg["experiment"]["clock_tolerance_seconds"], 0.01, 0.5, "clock tolerance")
        if type(cfg["lab"]["isolation_confirmed"]) is not bool:
            raise ValueError("isolation_confirmed must be boolean")
        if not re.fullmatch(r"[a-z_][a-z0-9_-]*", cfg["ssh"]["user"]):
            raise ValueError("Invalid SSH user")
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", cfg["ssh"]["remote_root"]):
            raise ValueError("Remote root must be an absolute path without shell characters")
    except (KeyError, TypeError) as error:
        raise ValueError(f"Invalid configuration: {error}") from error
    return cfg


def save_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        json.dump(value, out, indent=2, allow_nan=False)
        out.write("\n")
    temporary.chmod(0o640)
    temporary.replace(path)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def versions() -> dict:
    result = {"python": platform.python_version(), "platform": platform.platform()}
    for name in ("cicflowmeter", "numpy", "pandas", "scikit-learn", "joblib"):
        try:
            result[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            result[name] = "not installed"
    return result


def command(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs)


def network_check(cfg: dict, role: str, require_confirmation: bool = True) -> str:
    if require_confirmation and not cfg["lab"]["isolation_confirmed"]:
        raise ValueError("Verify hypervisor host-only isolation and set isolation_confirmed: true")
    own = cfg["lab"][f"{role}_ip"]
    peer = cfg["lab"]["victim_ip" if role == "generator" else "generator_ip"]
    interfaces = json.loads(command(["ip", "-j", "address", "show"]).stdout)
    matches = [
        i["ifname"] for i in interfaces for a in i.get("addr_info", []) if a.get("local") == own
    ]
    if len(matches) != 1:
        raise ValueError(f"Expected one interface assigned {own}")
    routes = json.loads(command(["ip", "-j", "route", "get", peer]).stdout)
    if len(routes) != 1 or routes[0].get("dev") != matches[0] or "gateway" in routes[0]:
        raise ValueError("Peer must be directly connected over the lab interface")
    # Inspect all policy routing tables and both protocol families.
    for family in ("-4", "-6"):
        all_routes = json.loads(
            command(["ip", "-j", family, "route", "show", "table", "all"]).stdout
        )
        for route in all_routes:
            if route.get("dst") == "default" or route.get("gateway"):
                raise ValueError("Disconnect NAT/bridged adapters and remove routed connectivity")
    net = ipaddress.IPv4Network(cfg["lab"]["subnet"])
    for interface in interfaces:
        for address in interface.get("addr_info", []):
            if address.get("scope") != "global":
                continue
            ip = ipaddress.ip_address(address["local"])
            if ip.version != 4 or ip not in net or interface["ifname"] != matches[0]:
                raise ValueError("Unexpected global network address; disconnect extra adapters")
    for path in ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"):
        if Path(path).read_text().strip() != "0":
            raise ValueError(f"Disable forwarding explicitly: {path}")
    return matches[0]


def cli_entry(main: Any) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, yaml.YAMLError) as error:
        logging.error("%s", error)
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            logging.error("%s", error.stderr[-8000:])
        raise SystemExit(1) from error
