import json
import threading
from unittest.mock import patch

import pytest

from lab.common import bounded, identifier, load_config, network_check, validate_target
from lab.server import LabHTTPServer
from lab.traffic import http_operation, run_scenario


@pytest.mark.parametrize(
    "target",
    [
        "8.8.8.8",
        "example.com",
        "127.0.0.1",
        "192.168.56.1",
        "192.168.56.255",
        "::1",
        "192.168.57.20",
    ],
)
def test_targets_rejected(cfg, target):
    with pytest.raises(ValueError):
        validate_target(target, cfg)


def test_config_and_target(cfg):
    assert validate_target("192.168.56.20", cfg) == "192.168.56.20"


@pytest.mark.parametrize("value", ["../escape", "a;id", "", "a b", "a" * 65])
def test_bad_identifier(value):
    with pytest.raises(ValueError):
        identifier(value)


@pytest.mark.parametrize("value", [float("inf"), float("nan"), -1, 501, True])
def test_bad_bounds(value):
    with pytest.raises(ValueError):
        bounded(value, 1, 500, "count")


def test_bad_configuration(tmp_path, cfg):
    import yaml

    cfg["traffic"]["max_connections"] = 5
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump(cfg))
    with pytest.raises(ValueError):
        load_config(path)


def test_requires_isolation_confirmation(cfg):
    cfg["lab"]["isolation_confirmed"] = False
    with pytest.raises(ValueError, match="host-only"):
        network_check(cfg, "generator")


@pytest.mark.parametrize("scenario", ["benign", "port_scan", "http_burst"])
def test_bounded_scenarios(cfg, tmp_path, scenario):
    fake = {"success": True, "status": 200}
    with (
        patch("lab.traffic.network_check", return_value="lab0"),
        patch("lab.traffic.time.sleep"),
        patch("lab.traffic.http_operation", return_value=fake),
        patch("lab.traffic.scan_operation", return_value=fake),
    ):
        path = tmp_path / "journal.json"
        result = run_scenario(cfg, scenario, "fixture", path, {"max_requests": 3})
    assert result["status"] == "completed"
    assert result["operation_count"] == 3
    assert json.loads(path.read_text())["start"] <= result["end"]


def test_rejects_unsafe_override(cfg, tmp_path):
    with pytest.raises(ValueError):
        run_scenario(cfg, "benign", "fixture", tmp_path / "x.json", {"max_requests": 501})


@pytest.mark.integration
def test_real_local_http_service(tmp_path):
    with LabHTTPServer(("127.0.0.1", 0), tmp_path / "requests.jsonl") as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            assert http_operation("127.0.0.1", port, "127.0.0.1", "/medium", 1)["bytes"] == 32768
            assert http_operation("127.0.0.1", port, "127.0.0.1", "/health", 1)["success"]
            assert not http_operation("127.0.0.1", port, "127.0.0.1", "/missing", 1)["success"]
        finally:
            server.shutdown()
            thread.join()
    events = [json.loads(line) for line in (tmp_path / "requests.jsonl").read_text().splitlines()]
    assert len(events) == 3


@pytest.mark.parametrize("unsafe", ["127.0.0.0/24", "192.0.2.0/24", "169.254.0.0/24"])
def test_only_rfc1918_lab_subnets(cfg, unsafe):
    import ipaddress

    net = ipaddress.IPv4Network(unsafe)
    cfg["lab"]["subnet"] = unsafe
    cfg["lab"]["victim_ip"] = str(net.network_address + 20)
    with pytest.raises(ValueError):
        validate_target(cfg["lab"]["victim_ip"], cfg)


@pytest.mark.parametrize("routed", [False, True])
def test_network_route_validation(cfg, monkeypatch, routed):
    from pathlib import Path
    from types import SimpleNamespace

    import lab.common as common

    cfg["lab"]["isolation_confirmed"] = True

    def fake(args, **kwargs):
        if "address" in args:
            data = [
                {
                    "ifname": "lab0",
                    "addr_info": [{"local": cfg["lab"]["generator_ip"], "scope": "global"}],
                }
            ]
        elif "get" in args:
            data = [{"dev": "lab0"}]
        else:
            data = [{"dst": "default", "gateway": "192.168.56.1"}] if routed else []
        return SimpleNamespace(stdout=json.dumps(data))

    monkeypatch.setattr(common, "command", fake)
    monkeypatch.setattr(Path, "read_text", lambda *a, **k: "0")
    if routed:
        with pytest.raises(ValueError, match="routed"):
            network_check(cfg, "generator")
    else:
        assert network_check(cfg, "generator") == "lab0"
