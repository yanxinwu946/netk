"""End-to-end CLI tests: entry points, flag placement, schema, doctor, packaging."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def run(args: list[str], use_module: bool = False) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    if use_module:
        command = [sys.executable, "-m", "netk", *args]
    else:
        command = [sys.executable, str(ROOT / "netk.py"), *args]
    return subprocess.run(
        command, capture_output=True, text=True, timeout=60, env=env, cwd=str(ROOT)
    )


def test_shim_version():
    result = run(["--version"])
    assert result.returncode == 0
    assert result.stdout.strip() == "netk 0.2.0"


def test_module_entry_point():
    result = run(["--version"], use_module=True)
    assert result.returncode == 0
    assert "netk 0.2.0" in result.stdout


def test_help_exits_zero():
    result = run(["--help"])
    assert result.returncode == 0
    assert "doctor" in result.stdout
    assert "schema" in result.stdout


def test_usage_error_is_json_and_exit_2():
    result = run(["dns", "example.com", "NOPE", "--json"])
    payload = json.loads(result.stdout)
    assert result.returncode == 2
    assert payload["ok"] is False
    assert payload["error_type"] == "usage"
    assert list(payload)[:5] == ["ok", "cmd", "rc", "error_type", "error"]


def test_missing_command_is_json_usage_error():
    result = run(["--json"])
    payload = json.loads(result.stdout)
    assert result.returncode == 2
    assert payload["error_type"] == "usage"


def test_json_flag_works_on_both_sides():
    left = json.loads(run(["--json", "doctor"]).stdout)
    right = json.loads(run(["doctor", "--json"]).stdout)
    assert left.keys() == right.keys()
    assert left["cmd"] == right["cmd"] == "doctor"


def test_schema_is_valid_json_schema():
    result = run(["schema", "--json"])
    assert result.returncode == 0
    document = json.loads(result.stdout)
    assert document["$schema"].startswith("https://json-schema.org/")
    assert document["type"] == "object"
    assert document["required"] == ["ok", "cmd", "rc", "error_type", "error"]
    assert set(document["x-netk-payload"]) == {"ping", "dns", "tcp", "tls", "http", "doctor"}
    assert "slo" in document["properties"]


def test_schema_pretty_by_default():
    result = run(["schema"])
    assert result.returncode == 0
    assert result.stdout.lstrip().startswith("{")


def test_doctor_reports_local_facts():
    result = run(["doctor", "--json"])
    payload = json.loads(result.stdout)
    assert result.returncode == 0
    assert payload["ok"] is True
    assert payload["resolvers"]["servers"]
    assert payload["checks"]
    assert payload["egress_ip"]


def test_packaging_single_file():
    build = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "build_single.py")],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(ROOT),
    )
    assert build.returncode == 0, build.stderr
    artifact = ROOT / "dist" / "netk.pyz"
    assert artifact.exists()
    with zipfile.ZipFile(artifact) as archive:
        names = archive.namelist()
    assert "netk/py.typed" in names
    assert not [name for name in names if "__pycache__" in name or ".egg-info" in name]
    result = subprocess.run(
        [sys.executable, str(artifact), "--version"], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0
    assert "netk 0.2.0" in result.stdout


def test_slo_violation_exits_4():
    ok = run(["doctor", "--json", "--slo", "resolver_count>=1"])
    assert ok.returncode == 0
    assert json.loads(ok.stdout)["slo"]["passed"] is True

    bad = run(["doctor", "--json", "--slo", "resolver_count<0"])
    payload = json.loads(bad.stdout)
    assert bad.returncode == 4
    assert payload["slo"]["passed"] is False
