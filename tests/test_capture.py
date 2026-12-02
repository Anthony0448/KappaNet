import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from lab.capture import capture_filter, process_matches
from lab.controller import Victim
from lab.pcap import validate_pcap


def test_capture_filter(cfg):
    value = capture_filter(cfg, "benign")
    assert "192.168.56.10" in value and "192.168.56.20" in value
    assert "tcp" in value and "port 8000" in value and "port 22" not in value
    assert "port 8443" in capture_filter(cfg, "port_scan")


def test_stale_capture_process():
    assert not process_matches({"worker_pid": 999999999, "worker_start_ticks": "0"})


@pytest.mark.parametrize("content", [b"", b"bad", b"\xd4\xc3\xb2\xa1" + b"\0" * 20])
def test_invalid_pcap(tmp_path, content):
    path = tmp_path / "bad.pcap"
    path.write_bytes(content)
    with pytest.raises(ValueError):
        validate_pcap(path)


def test_empty_and_truncated_pcap(synthetic_pcap):
    content = synthetic_pcap.read_bytes()
    synthetic_pcap.write_bytes(content[:24])
    with pytest.raises(ValueError, match="Empty"):
        validate_pcap(synthetic_pcap)
    synthetic_pcap.write_bytes(content[:-8])
    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        validate_pcap(synthetic_pcap)


@pytest.mark.integration
def test_valid_fixture_pcap(synthetic_pcap):
    assert validate_pcap(synthetic_pcap)["packet_count"] == 6


def test_key_only_capture_protocol(cfg):
    victim = Victim(cfg)
    calls = []

    def fake(args, timeout=30):
        calls.append(args)
        return json.dumps({"status": "capturing" if "start" in args else "completed"})

    with patch.object(victim, "run", side_effect=fake):
        assert victim.capture("start", "benign", "fixture")["status"] == "capturing"
        assert victim.capture("stop")["status"] == "completed"
    assert calls[0] == [
        "sudo",
        "-n",
        "/usr/local/sbin/kappanet-capture",
        "start",
        "benign",
        "fixture",
    ]
    assert "BatchMode=yes" in victim.options and "StrictHostKeyChecking=yes" in victim.options


@pytest.mark.parametrize("limit", [False, True])
def test_capture_worker_cleanup(cfg, tmp_path, monkeypatch, limit):
    """Exercise supervisor lifecycle with a fake tcpdump, not privileged capture."""
    import signal
    from types import SimpleNamespace

    import lab.capture as capture

    monkeypatch.setattr(capture, "BASE", tmp_path)
    monkeypatch.setattr(capture, "STATE", tmp_path / "active.json")
    monkeypatch.setattr(capture, "load_config", lambda _: cfg)
    monkeypatch.setattr(capture, "network_check", lambda *_: "lab0")
    monkeypatch.setattr(capture, "process_ticks", lambda _: "123")
    monkeypatch.setattr(
        capture, "command", lambda *a, **k: SimpleNamespace(stdout="tcpdump fixture")
    )
    monkeypatch.setattr(capture, "validate_pcap", lambda _: {"packet_count": 6})
    handlers = {}
    monkeypatch.setattr(
        capture.signal, "signal", lambda number, handler: handlers.update({number: handler})
    )
    signals = []

    class FakeTcpdump:
        pid = 12345
        returncode = None

        def __init__(self, args, **kwargs):
            Path(args[args.index("-w") + 1]).write_bytes(b"fixture only")
            kwargs["stderr"].write("listening on lab0\n6 packets captured\n")
            kwargs["stderr"].flush()

        def poll(self):
            return self.returncode

        def send_signal(self, number):
            signals.append(number)
            self.returncode = 0

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(capture.subprocess, "Popen", FakeTcpdump)
    if limit:
        times = iter([0, 1000])
        monkeypatch.setattr(capture.time, "monotonic", lambda: next(times))
    else:
        monkeypatch.setattr(capture.time, "sleep", lambda _: handlers[signal.SIGUSR1]())
    capture.worker("benign", "fixture")
    state = json.loads((tmp_path / "benign_fixture.capture.json").read_text())
    assert state["status"] == ("failed" if limit else "completed")
    assert state["validation"]["packet_count"] == 6
    assert signal.SIGINT in signals


def test_controller_stops_capture_on_scenario_failure(cfg, tmp_path, monkeypatch):
    import lab.controller as controller

    calls = []

    class FakeVictim:
        def __init__(self, config):
            pass

        def preflight(self):
            return {}

        def capture(self, action, *args):
            calls.append(action)
            return {
                "experiment_id": "fixture",
                "status": "capturing" if action == "start" else "failed",
                "capture_file": "benign_fixture.pcap",
            }

        def fetch(self, *args):
            raise OSError("fixture transfer failure")

    monkeypatch.setattr(controller, "ROOT", tmp_path)
    monkeypatch.setattr(controller, "Victim", FakeVictim)
    monkeypatch.setattr(controller, "network_check", lambda *a: "lab0")
    monkeypatch.setattr(controller, "http_operation", lambda *a: {"success": True})
    monkeypatch.setattr(controller.time, "sleep", lambda _: None)

    def fail(*args):
        raise ValueError("fixture scenario failure")

    monkeypatch.setattr(controller, "run_scenario", fail)
    with pytest.raises(ValueError, match="scenario failure"):
        controller.run_experiment(cfg, "benign", "fixture")
    assert calls == ["start", "stop"]
    manifest = json.loads((tmp_path / "data/manifests/fixture.json").read_text())
    assert manifest["status"] == "failed"
