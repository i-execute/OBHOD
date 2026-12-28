from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "Storage" / "remote" / "ddos_agent.py"

TABLE_BODY = """table inet obhod_ddos {
\tset syn_flood {
\t\ttype ipv4_addr
\t\tflags dynamic,timeout
\t\ttimeout 1h
\t\tsize 65536
\t\telements = { 203.0.113.7 timeout 58m20s, 203.0.113.9 timeout 59m }
\t}
\tchain input {
\t\ttype filter hook input priority raw; policy accept;
\t\tct state invalid counter packets 12 bytes 720 drop
\t\ttcp flags & (fin|syn|rst|ack) == 0x0 counter packets 3 bytes 120 drop
\t\tip saddr @syn_flood counter packets 991 bytes 59460 drop
\t\tct state new tcp flags & (fin|syn|rst|ack) == syn update @syn_flood { ip saddr limit rate over 60/second burst 40 packets } counter packets 4242 bytes 254520 accept
\t\tct state new counter packets 77 bytes 4620 accept
\t}
}
"""


def load(name: str = "obhod_ddos"):
    spec = importlib.util.spec_from_file_location(name, AGENT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def script(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


@pytest.fixture()
def bench(tmp_path: Path):
    module = load("obhod_ddos_%d" % id(tmp_path))
    bins = tmp_path / "bin"
    bins.mkdir()
    log = tmp_path / "calls.log"
    loaded = tmp_path / "loaded.nft"
    nft = script(
        bins / "nft",
        "\n".join(
            [
                "#!/bin/sh",
                'printf "%s\\n" "$*" >> "$STUB_LOG"',
                'case "$1" in',
                '  list) if [ "$2" = tables ]; then if [ -s "$STUB_LOADED" ]; then echo "table inet obhod_ddos"; fi; exit 0; fi; if [ -s "$STUB_LOADED" ]; then sed -n "/^table inet obhod_ddos/,\\$p" "$STUB_LOADED"; exit 0; fi; echo "nft: no such file" >&2; exit 1 ;;',
                '  -c) exit "${STUB_CHECK:-0}" ;;',
                '  -f) if [ -f "$STUB_FAIL" ]; then echo "syntax error" >&2; exit 1; fi; cp "$2" "$STUB_LOADED"; exit 0 ;;',
                '  delete) : > "$STUB_LOADED"; exit 0 ;;',
                "esac",
                "exit 0",
                "",
            ]
        ),
    )
    systemctl = script(
        bins / "systemctl",
        "\n".join(["#!/bin/sh", 'printf "systemctl %s\\n" "$*" >> "$STUB_LOG"', 'case "$1" in is-active) echo inactive; exit 3;; is-enabled) echo disabled; exit 1;; esac', "exit 0", ""]),
    )
    sysctl = script(
        bins / "sysctl",
        "\n".join(["#!/bin/sh", 'printf "sysctl %s\\n" "$*" >> "$STUB_LOG"', "exit 0", ""]),
    )
    ss = script(
        bins / "ss",
        "#!/bin/sh\n"
        "cat <<'EOF'\n"
        'LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("xray",pid=11,fd=3))\n'
        'LISTEN 0 4096 0.0.0.0:54321 0.0.0.0:* users:(("x-ui",pid=12,fd=3))\n'
        'LISTEN 0 128 127.0.0.1:10085 0.0.0.0:* users:(("xray",pid=11,fd=4))\n'
        'LISTEN 0 4096 9.9.9.9:6379 0.0.0.0:* users:(("redis-server",pid=13,fd=3))\n'
        'LISTEN 0 4096 bad:port 0.0.0.0:*\n'
        'LISTEN 0 4096 0.0.0.0:99999 0.0.0.0:*\n'
        "EOF\n"
        "exit 0\n",
    )
    env = {
        "STUB_LOG": str(log),
        "STUB_LOADED": str(loaded),
        "STUB_FAIL": str(tmp_path / "fail.flag"),
        "STUB_CHECK": "0",
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    for key, value in env.items():
        os.environ[key] = value

    def argv(*extra: str) -> list[str]:
        return [
            "--dir=%s" % tmp_path,
            "--nft=%s" % nft,
            "--systemctl=%s" % systemctl,
            "--sysctl=%s" % sysctl,
            "--ss=%s" % ss,
            *extra,
        ]

    class Bench:
        pass

    holder = Bench()
    holder.module = module
    holder.root = tmp_path
    holder.bins = bins
    holder.log = log
    holder.loaded = loaded
    holder.fail = tmp_path / "fail.flag"
    holder.argv = argv
    holder.env = env

    def run(*extra: str) -> dict:
        proc = subprocess.run(
            [sys.executable, str(AGENT), *((extra or ("status",))[:1]), *argv(), *(extra[1:] if extra else ())],
            capture_output=True,
            text=True,
            timeout=60,
            env={**env, **{key: value for key, value in os.environ.items() if key.startswith("STUB_")}},
        )
        assert proc.stdout.count("\n") == 1, proc.stdout + proc.stderr
        return json.loads(proc.stdout)

    holder.run = run
    return holder


def test_status_without_rules(bench) -> None:
    payload = bench.run("status")
    assert payload["ok"] is True
    assert payload["data"]["installed"] is False
    assert payload["data"]["table"] is False
    assert "nft" in payload["data"]["notice"] or payload["data"]["notice"]


def test_install_writes_and_loads(bench) -> None:
    payload = bench.run("install", "--ports=22,443", "--syn_rate=80")
    data = payload["data"]
    assert payload["ok"] is True
    assert (bench.root / "ddos.nft").is_file()
    assert "limit rate over 80/second" in (bench.root / "ddos.nft").read_text(encoding="utf-8")
    assert json.loads((bench.root / "ddos.json").read_text(encoding="utf-8"))["syn_rate"] == 80
    assert bench.loaded.is_file()
    assert "-c -f" in bench.log.read_text(encoding="utf-8")
    assert data["policy"]["ports"] == "22,443"


def test_the_unit_is_written_without_modifying_global_sysctl(bench) -> None:
    path = bench.root / "99-obhod-ddos.conf"
    payload = bench.run("install")
    unit = (bench.root / "obhod-ddos.service").read_text(encoding="utf-8")
    assert "ExecStart=" in unit and "restore" in unit and "ExecStop=" not in unit
    assert "RemainAfterExit=yes" in unit
    assert not path.exists()
    assert payload["data"]["sysctl"]["applied"] is False and payload["data"]["sysctl"]["written"] is False
    path.write_text("owner legacy values\n")
    payload = bench.run("install")
    assert path.read_text() == "owner legacy values\n"
    assert payload["data"]["sysctl"]["legacy_file_retained"] is True
    assert "sysctl -p" not in bench.log.read_text(encoding="utf-8")


def test_a_broken_ruleset_is_never_loaded(bench) -> None:
    os.environ["STUB_CHECK"] = "1"
    try:
        payload = bench.run("install")
    finally:
        os.environ["STUB_CHECK"] = "0"
    assert payload["ok"] is False
    assert payload["code"] == "bad_rules"
    assert not (bench.root / "ddos.nft").exists()
    assert not bench.loaded.exists()


def test_a_failed_apply_rolls_back(bench) -> None:
    bench.run("install", "--syn_rate=60")
    first = (bench.root / "ddos.nft").read_text(encoding="utf-8")
    bench.fail.write_text("x", encoding="utf-8")
    payload = bench.run("install", "--syn_rate=120")
    assert payload["ok"] is False
    assert payload["code"] == "apply"
    assert (bench.root / "ddos.nft").read_text(encoding="utf-8") == first
    assert "limit rate over 60/second" in bench.loaded.read_text(encoding="utf-8")


def test_install_is_idempotent(bench) -> None:
    bench.run("install", "--ports=22,443")
    first = (bench.root / "ddos.nft").read_text(encoding="utf-8")
    bench.run("install", "--ports=22,443")
    assert (bench.root / "ddos.nft").read_text(encoding="utf-8") == first


def test_full_ruleset_backups_cover_first_install_mutation_and_remove(bench) -> None:
    assert bench.run("install", "--syn_rate=60")["ok"]
    backups = sorted((bench.root / "backups").glob("nft-before-*.nft"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == ""
    assert bench.run("install", "--syn_rate=120")["ok"]
    backups = sorted((bench.root / "backups").glob("nft-before-*.nft"))
    assert len(backups) == 2
    assert any("limit rate over 60/second" in item.read_text(encoding="utf-8") for item in backups)
    assert bench.run("remove")["ok"]
    assert len(list((bench.root / "backups").glob("nft-before-*.nft"))) == 3


def test_backup_refuses_a_truncated_full_ruleset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load("obhod_ddos_backup_%d" % id(tmp_path))
    monkeypatch.setattr(module, "run", lambda argv, timeout=60: (0, "x" * module.MAX_OUTPUT, ""))
    with pytest.raises(module.DDosError) as error:
        module.persist_firewall_backup({"dir": str(tmp_path)}, "/bin/nft")
    assert error.value.code == "backup_failed"
    assert not list((tmp_path / "backups").glob("*.nft"))


def test_the_ports_cannot_inject_a_rule(bench) -> None:
    payload = bench.run("install", "--ports=22;include /etc/passwd,443")
    body = (bench.root / "ddos.nft").read_text(encoding="utf-8")
    assert "passwd" not in body
    assert "include" not in body
    assert payload["data"]["policy"]["ports"] == "22,443"


def test_absurd_limits_are_clamped(bench) -> None:
    payload = bench.run("install", "--syn_rate=999999999", "--set_size=1", "--ban_timeout=-5")
    policy = payload["data"]["policy"]
    assert policy["syn_rate"] == 100000
    assert policy["set_size"] >= 1024
    assert policy["ban_timeout"] >= 60


def test_status_reads_the_counters(bench) -> None:
    bench.run("install")
    bench.loaded.write_text(TABLE_BODY, encoding="utf-8")
    data = bench.run("status")["data"]
    assert data["table"] is True
    assert data["syn_flood"] == ["203.0.113.7", "203.0.113.9"]
    assert data["counters"]["invalid"] == 12
    assert data["counters"]["syn_drop"] == 991
    assert data["counters"]["syn_new"] == 4242
    assert data["counters"]["accepted"] == 77


def test_remove_takes_everything_away(bench) -> None:
    bench.run("install")
    payload = bench.run("remove")
    assert payload["ok"] is True
    assert not (bench.root / "ddos.nft").exists()
    assert not (bench.root / "obhod-ddos.service").exists()
    assert "delete table inet obhod_ddos" in bench.log.read_text(encoding="utf-8")


def test_disable_keeps_the_files(bench) -> None:
    bench.run("install")
    bench.run("disable")
    assert (bench.root / "ddos.nft").is_file()
    assert "delete table inet obhod_ddos" in bench.log.read_text(encoding="utf-8")


def test_probe_reports_what_is_listening(bench) -> None:
    data = bench.run("probe")["data"]
    ports = [row["port"] for row in data["rows"]]
    assert 443 in ports and 54321 in ports
    assert all(1 <= port <= 65535 for port in ports)
    assert data["count"] == len(data["rows"])


def test_probe_drops_garbage_rows(bench) -> None:
    data = bench.run("probe")["data"]
    assert all(isinstance(row["port"], int) for row in data["rows"])
    assert all(row["address"] in {"", "0.0.0.0", "127.0.0.1", "9.9.9.9"} for row in data["rows"])


def test_successful_ss_output_never_falls_back_to_host_proc(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load("obhod_ddos_ss_%d" % id(monkeypatch))
    monkeypatch.setattr(module, "binary", lambda flags, name, fallback: "/bin/ss" if name == "ss" else "")
    monkeypatch.setattr(module, "run", lambda argv, timeout=60: (0, "not a listener row\n", ""))
    monkeypatch.setattr(module, "listening_from_proc", lambda: pytest.fail("proc fallback is not allowed"))
    data = module.probe({})
    assert data == {"rows": [], "count": 0, "source": "ss"}


def test_ss_rows_keep_udp_listener_protocol(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load("obhod_ddos_udp_%d" % id(monkeypatch))
    monkeypatch.setattr(module, "binary", lambda flags, name, fallback: "/bin/ss" if name == "ss" else "")
    monkeypatch.setattr(module, "run", lambda argv, timeout=60: (0, "udp UNCONN 0 0 0.0.0.0:56917 0.0.0.0:*\n", ""))
    assert module.ss_rows({}) == [{"port": 56917, "proto": "udp", "process": "", "address": "0.0.0.0"}]


def test_the_config_path_cannot_escape(bench) -> None:
    payload = bench.run("status", "--config=../../etc/shadow")
    assert payload["ok"] is False
    assert payload["code"] == "bad_path"


def test_an_unknown_command_is_refused(bench) -> None:
    payload = bench.run("explode")
    assert payload["ok"] is False
    assert payload["code"] == "bad_command"


def test_missing_nft_is_reported_not_hidden(bench) -> None:
    payload = bench.run("install", "--nft=/nonexistent/nft")
    assert payload["ok"] is False
    assert payload["code"] == "no_nft"
    assert not (bench.root / "ddos.nft").exists()


def test_the_render_command_shows_both_files(bench) -> None:
    data = bench.run("render")["data"]
    assert data["rules"].startswith("table inet obhod_ddos {")
    assert data["sysctl"] == ""
    assert "left unchanged" in data["sysctl_note"]


def test_concurrent_installs_keep_the_file_whole(bench) -> None:
    def worker(index: int) -> None:
        bench.run("install", "--syn_rate=%d" % (40 + index))

    threads = [threading.Thread(target=worker, args=(item,)) for item in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    body = (bench.root / "ddos.nft").read_text(encoding="utf-8")
    assert body.startswith("table inet obhod_ddos {")
    assert body.count("{") == body.count("}")
    assert json.loads((bench.root / "ddos.json").read_text(encoding="utf-8"))["syn_rate"] >= 40


def test_the_agent_never_prints_a_traceback(bench) -> None:
    for command in ("status", "probe", "info", "render", "disable"):
        payload = bench.run(command)
        assert "Traceback" not in json.dumps(payload)


def test_a_hostile_config_file_is_sanitised(bench) -> None:
    (bench.root / "ddos.json").write_text(
        json.dumps({"ports": "22,443", "syn_rate": True, "ban_timeout": "forever", "set_size": [1, 2], "enabled": "yes"}),
        encoding="utf-8",
    )
    data = bench.run("status")["data"]
    assert data["policy"]["syn_rate"] == 60
    assert data["policy"]["ban_timeout"] == 3600
    assert data["policy"]["set_size"] == 65536


def test_a_broken_config_file_does_not_crash(bench) -> None:
    (bench.root / "ddos.json").write_text("{not json", encoding="utf-8")
    assert bench.run("status")["ok"] is True


def test_the_agent_has_no_writable_state_outside_its_directory(bench) -> None:
    body = AGENT.read_text(encoding="utf-8")
    assert "/tmp/" not in body
    assert "TMPDIR" not in body


def test_ddos_rules_use_the_current_freeturn_port_without_opening_it(tmp_path: Path) -> None:
    module = load("obhod_ddos_ft_%d" % id(tmp_path))
    policy = module.policy_from({"ports": "443,56696", "freeturn_ports": "56696"}, {})
    rules = module.rules_text(policy, {"dir": str(tmp_path)})
    assert "udp dport 56696 accept" not in rules
    assert "set freeturn_ports { type inet_service; elements = { 56696 };" in rules
    assert "set udp_detector_ports { type inet_service; elements = { 443 };" in rules
    assert "udp dport @udp_detector_ports ip saddr . udp dport @udp_flood counter drop" in rules
    assert "udp dport @udp_detector_ports update @udp_meter" in rules


def test_turn_relay_allow_requires_a_factual_freeturn_port(tmp_path: Path) -> None:
    module = load("obhod_ddos_turn_allow_%d" % id(tmp_path))
    inactive = module.policy_from({"turn_allow": "8.8.8.8"}, {})
    assert inactive["turn_allow"] == []
    active = module.policy_from({"freeturn_ports": "56696", "turn_allow": "8.8.8.8,85.217.140.2"}, {})
    assert active["turn_allow"] == ["8.8.8.8"]
    rules = module.rules_text(active, {"dir": str(tmp_path)})
    assert "ip saddr @turn_allow_v4 udp dport @freeturn_ports accept" in rules
    assert "ip saddr @turn_allow_v4 accept" not in rules
    assert "ip saddr @rkn_allow_v4 accept" not in rules
    blocked = module.policy_from({"freeturn_ports": "56696", "turn_allow": "8.8.8.8", "manual_bans": "8.8.8.8"}, {})
    blocked_rules = module.rules_text(blocked, {"dir": str(tmp_path)})
    assert blocked_rules.index("ip saddr @manual_ban_v4 counter drop") < blocked_rules.index("ip saddr @turn_allow_v4 udp dport @freeturn_ports accept")
    assert module.parse_rkn_exceptions("85.217.149.2 udp 443;8.8.8.8 udp 443") == ["8.8.8.8 udp 443"]


def test_no_fixed_vk_calls_exceptions_remain(tmp_path: Path) -> None:
    module = load("obhod_ddos_no_fixed_vk_%d" % id(tmp_path))
    legacy_cidr = ".".join(("193", "203", "43", "0")) + "/24"
    rules = module.rules_text(module.policy_from({"ports": "443"}, {}), {"dir": str(tmp_path)})
    assert legacy_cidr not in rules


def test_protocol_matches_bot_transport(bench) -> None:
    from BOT.xrayrpc import parse_response

    response = parse_response(json.dumps(bench.run("status")))
    assert response.result == "ok"
    bad = parse_response(json.dumps(bench.run("unknown")))
    assert bad.result == "err"
    assert bad.code == "bad_command"


def test_atomic_replacement_keeps_loaded_rules_on_failure(bench) -> None:
    assert bench.run("install")["ok"]
    before = bench.loaded.read_bytes()
    bench.fail.touch()
    assert not bench.run("install", "--ports=9999")["ok"]
    assert bench.loaded.read_bytes() == before
    commands = bench.log.read_text()
    assert "delete table inet obhod_ddos" not in commands


def test_partial_sync_preserves_previous_subnets(bench) -> None:
    module = bench.module
    flags = module.parse_flags(bench.argv())
    module.write_atomic(module.rkn_path(flags), json.dumps({"v4": ["5.143.224.0/24"], "v6": []}))
    flags.update({"rkn_zhex": __import__("BOT.antiddos", fromlist=["encode_rkn_zhex"]).encode_rkn_zhex(["37.9.13.0/24"], []), "preserve_existing": "1"})
    module.rkn_sync(flags)
    stored = module.read_json(module.rkn_path(flags))
    assert "5.143.224.0/24" in stored["v4"]
    assert "37.9.13.0/24" in stored["v4"]


def test_missing_live_table_is_not_active(bench) -> None:
    result = bench.run("status")
    assert result["data"]["rkn_enabled"] is False
    assert result["data"]["rkn_v4_count"] == 0
