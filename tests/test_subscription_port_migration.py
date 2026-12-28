from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from BOT.store import Store, StoreError

INSTALLER = Path(__file__).resolve().parents[1] / "Storage" / "obhod_install.sh"


def installer_port(path: Path) -> str:
    script = '''
installer="$1"; state="$2"; python="$3"; set --; source "$installer"
STATE_DIR="$state"; PYTHON_BIN="$python"
persisted_sub_port
'''
    result = subprocess.run(
        ["bash", "-c", script, "fixture", str(INSTALLER), str(path.parent), sys.executable],
        env={**os.environ, "OBHOD_LIB": "1"}, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@pytest.mark.parametrize(("top", "nested", "expected"), [
    ({}, {"sub_port": 37777}, 37777),
    ({"sub_port": 2096}, {"sub_port": 37777}, 37777),
    ({"sub_port": 45678}, {"sub_port": 37777}, 37777),
    ({"sub_port": 45678}, {"sub_port": 2096}, 45678),
    ({"sub_port": 45678}, {"sub_port": 0}, 45678),
    ({"sub_port": 45678}, {}, 45678),
    ({}, {"sub_port": 2096}, 2096),
])
def test_sub_port_migration_same_in_store_and_installer(tmp_path, top, nested, expected):
    store = Store(tmp_path / "state.json")
    raw = {**top, "xray": {
        **nested, "sub_enabled": True, "tunnel_enabled": True,
        "tunnel_host": "obhod.tail1234.ts.net:8443",
        "sub_all_id": "A" * 64, "sub_all_key": "B" * 64,
    }}
    original = json.dumps(raw).encode()
    store.path.write_bytes(original)
    store.path.chmod(0o600)
    assert installer_port(store.path) == str(expected)
    loaded = store.load()
    assert store.path.read_bytes() == original
    assert loaded.sub_port == expected == loaded.xray.sub_port
    assert loaded.xray.ensure_sub_all() == ("A" * 64, "B" * 64)
    assert loaded.xray.public_base() == "https://obhod.tail1234.ts.net:8443"
    for _ in range(3):
        store.save(loaded)
        loaded = store.load()
        assert loaded.sub_port == expected == loaded.xray.sub_port
        assert installer_port(store.path) == str(expected)


@pytest.mark.parametrize("target", ["root", "nested"])
@pytest.mark.parametrize("bad_port", [True, False, "37777", 37777.5, None, -1, 65536, {}, []])
def test_sub_port_migration_refuses_malformed_input(tmp_path, target, bad_port):
    store = Store(tmp_path / "state.json")
    raw = {"sub_port": 45678, "xray": {"sub_port": 37777}}
    if target == "root":
        raw["sub_port"] = bad_port
    else:
        raw["xray"]["sub_port"] = bad_port
    original = json.dumps(raw).encode()
    store.path.write_bytes(original)
    store.path.chmod(0o600)
    assert installer_port(store.path) == ""
    with pytest.raises(StoreError, match="existing state file is invalid"):
        store.load()
    assert store.path.read_bytes() == original
