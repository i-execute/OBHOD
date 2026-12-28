from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from BOT import release_versions

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "obhod_watchdog.py"
BASELINE = ROOT / "tools" / "obhod_protection.baseline.json"


def load_tool() -> object:
    spec = importlib.util.spec_from_file_location("obhod_watchdog", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def clone(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    shutil.copytree(
        ROOT,
        target,
        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".git", "*.pyc"),
    )
    return target


def run_tool(target: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(target / "tools" / "obhod_watchdog.py"), *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_the_shipped_tree_has_no_policy_violation() -> None:
    tool = load_tool()
    assert tool.policy_report() == {}


def test_the_baseline_is_sealed_and_matches_the_tree() -> None:
    tool = load_tool()
    body = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert body["version"] == 1
    assert set(body["files"]) == set(tool.PROTECTED)
    assert tool.verify() == []


def test_the_baseline_covers_every_file_it_claims() -> None:
    body = json.loads(BASELINE.read_text(encoding="utf-8"))
    for name, value in body["files"].items():
        assert (ROOT / name).is_file(), name
        assert len(value) == 64
        assert value == value.lower()


def test_a_touched_protected_file_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    guard = target / "BOT" / "guard.py"
    guard.write_text(guard.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "BOT/guard.py changed" in result.stdout


def test_a_removed_protection_is_reported_even_after_resealing(tmp_path: Path) -> None:
    target = clone(tmp_path)
    server = target / "Storage" / "remote" / "sub_server.py"
    server.write_text(
        server.read_text(encoding="utf-8").replace("hmac.compare_digest", "operator.eq"),
        encoding="utf-8",
    )
    run_tool(target, "seal")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "constant time" in result.stdout


def test_a_dropped_owner_gate_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    app = target / "BOT" / "app.py"
    app.write_text(app.read_text(encoding="utf-8").replace("who == self.admin_id", "True"), encoding="utf-8")
    run_tool(target, "seal")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "owner" in result.stdout.lower()


def test_a_shell_call_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    app = target / "BOT" / "app.py"
    app.write_text(
        app.read_text(encoding="utf-8") + "\n\ndef _escape(command):\n    return subprocess.run(command, shell=True)\n",
        encoding="utf-8",
    )
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "shell=True" in result.stdout


def test_a_firewall_policy_change_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    agent = target / "Storage" / "remote" / "fail2ban_agent.py"
    agent.write_text(
        agent.read_text(encoding="utf-8") + "\n\ndef wipe():\n    run([\"iptables\", \"-P\", \"INPUT\", \"DROP\"])\n",
        encoding="utf-8",
    )
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "default policy" in result.stdout


def test_a_key_injection_guard_removal_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    agent = target / "Storage" / "remote" / "ssh_agent.py"
    agent.write_text(agent.read_text(encoding="utf-8").replace("def clean_public_key", "def unused_key"), encoding="utf-8")
    run_tool(target, "seal")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "validate a public key" in result.stdout


def test_a_missing_baseline_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    (target / "tools" / "obhod_protection.baseline.json").unlink()
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "baseline is missing" in result.stdout


def test_a_new_protected_file_needs_a_reseal(tmp_path: Path) -> None:
    target = clone(tmp_path)
    baseline = target / "tools" / "obhod_protection.baseline.json"
    body = json.loads(baseline.read_text(encoding="utf-8"))
    body["files"].pop("BOT/seclog.py")
    baseline.write_text(json.dumps(body), encoding="utf-8")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "not in the baseline" in result.stdout


def test_the_cli_rejects_a_unknown_command() -> None:
    result = run_tool(ROOT, "please-break")
    assert result.returncode == 2
    assert "usage" in result.stdout


@pytest.mark.parametrize("name", ["policy", "seal"])
def test_the_cli_commands_work(tmp_path: Path, name: str) -> None:
    target = clone(tmp_path)
    result = run_tool(target, name)
    assert result.returncode == 0


def test_a_freeturn_release_without_a_valid_digest_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    registry = target / "BOT" / "release_versions.py"
    body = registry.read_text(encoding="utf-8")
    fallback = release_versions.FREETURN_FALLBACK_VERSION
    digest = release_versions.FREETURN_PINNED_SCRIPT_SHA256[fallback]
    fallback_entry = (
        '"fallback": {\n'
        f'        "version": "{fallback}",\n'
        f'        "sha256": "{digest}",'
    )
    tampered_entry = fallback_entry.replace(f'"sha256": "{digest}"', '"sha256": "invalid"')
    assert fallback_entry in body
    registry.write_text(body.replace(fallback_entry, tampered_entry, 1), encoding="utf-8")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "no valid FreeTurn installer digest" in result.stdout


def test_a_freeturn_fallback_below_its_minimum_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    registry = target / "BOT" / "release_versions.py"
    body = registry.read_text(encoding="utf-8")
    minimum = release_versions.FREETURN_MIN_VERSION
    parts = [int(part) for part in minimum.removeprefix("v").split(".")]
    parts[-1] -= 1
    below_minimum = "v" + ".".join(str(part) for part in parts)
    fallback = release_versions.FREETURN_FALLBACK_VERSION
    old = f'"fallback": {{\n        "version": "{fallback}",'
    new = f'"fallback": {{\n        "version": "{below_minimum}",'
    assert old in body
    registry.write_text(body.replace(old, new, 1), encoding="utf-8")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "FreeTurn fallback must not be below" in result.stdout


def test_a_digestless_install_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    agent = target / "Storage" / "remote" / "freeturn_agent.py"
    body = agent.read_text(encoding="utf-8").replace("    if not expected:\n", "    if False:\n", 1)
    agent.write_text(body, encoding="utf-8")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "without a published digest" in result.stdout


def test_a_tampered_freeturn_bundle_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    bundle = target / "Storage" / "remote" / "freeturn_install.b64"
    body = bundle.read_text(encoding="ascii")
    bundle.write_text(("A" if body[:1] != "A" else "B") + body[1:], encoding="ascii")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "bundled installer" in result.stdout


def test_a_missing_cloudflared_digest_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    agent = target / "Storage" / "remote" / "cloudflared_agent.py"
    body = agent.read_text(encoding="utf-8").replace('"amd64": "', '"amd64": "broken-', 1)
    agent.write_text(body, encoding="utf-8")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "cloudflared_agent.py has no pinned digest for amd64" in result.stdout


def test_a_pinned_default_xray_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    core = target / "BOT" / "xray.py"
    body = core.read_text(encoding="utf-8").replace("    version: str = LATEST_CHOICE\n", '    version: str = XRAY_VERSION\n', 1)
    core.write_text(body, encoding="utf-8")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "latest release by default" in result.stdout


def test_nested_modules_are_checked(tmp_path: Path) -> None:
    target = clone(tmp_path)
    nested = target / "BOT" / "network" / "unsafe.py"
    nested.parent.mkdir()
    nested.write_text("import subprocess\nsubprocess.run('bad', shell=True)\n", encoding="utf-8")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "BOT/network/unsafe.py" in result.stdout


def test_dropped_baseline_protection_is_reported(tmp_path: Path) -> None:
    target = clone(tmp_path)
    tool = target / "tools" / "obhod_watchdog.py"
    tool.write_text(tool.read_text(encoding="utf-8").replace('    "BOT/guard.py",\n', ''), encoding="utf-8")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "BOT/guard.py is no longer protected" in result.stdout


def test_native_inline_privacy_cannot_be_removed_by_resealing(tmp_path: Path) -> None:
    target = clone(tmp_path)
    path = target / "BOT" / "telegram.py"
    path.write_text(path.read_text(encoding="utf-8").replace("cache_time=0, private=True", "cache_time=60, private=False"), encoding="utf-8")
    run_tool(target, "seal")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "native inline responses must be private" in result.stdout


def test_unreviewed_dependency_and_nested_import_are_rejected(tmp_path: Path) -> None:
    target = clone(tmp_path)
    folder = target / "BOT" / "transport_test"
    folder.mkdir()
    (folder / "old.py").write_text("from other_client import Client\n", encoding="utf-8")
    with (target / "requirements.txt").open("a", encoding="utf-8") as stream:
        stream.write("\nother-client==1.0\n")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "BOT/transport_test/old.py imports unreviewed module other_client" in result.stdout
    assert "unreviewed runtime dependency" in result.stdout


def test_global_freeturn_cleanup_is_rejected_even_after_resealing(tmp_path: Path) -> None:
    target = clone(tmp_path)
    agent = target / "Storage" / "remote" / "freeturn_agent.py"
    agent.write_text(agent.read_text(encoding="utf-8") + '\n\ndef unsafe():\n    run_tool(["conntrack", "-F"])\n    run_tool(["nft", "flush", "ruleset"])\n', encoding="utf-8")
    run_tool(target, "seal")
    result = run_tool(target, "verify")
    assert result.returncode == 1
    assert "global connection-state flush is forbidden" in result.stdout
    assert "global nftables flush is forbidden" in result.stdout


def test_freeturn_cannot_reuse_ddos_table(tmp_path: Path) -> None:
    target = clone(tmp_path)
    agent = target / "Storage" / "remote" / "freeturn_agent.py"
    agent.write_text(agent.read_text(encoding="utf-8").replace('FT_PROXY_NFT_TABLE = "obhod_ftproxy"', 'FT_PROXY_NFT_TABLE = "obhod_ddos"'), encoding="utf-8")
    result = run_tool(target, "policy")
    assert result.returncode == 1
    assert "dedicated tables" in result.stdout
