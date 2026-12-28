from importlib.metadata import version
from pathlib import Path

import cryptg
from telethon.crypto import aes


def test_telethon_uses_native_cryptg_ige():
    assert version("cryptg") == "0.6.1"
    assert aes.cryptg is cryptg
    key, iv, data = bytes(range(32)), bytes(reversed(range(32))), bytes(range(64))
    encrypted = cryptg.encrypt_ige(data, key, iv)
    assert aes.AES.encrypt_ige(data, key, iv) == encrypted
    assert aes.AES.decrypt_ige(encrypted, key, iv) == data


def test_staged_runtime_checks_cryptg_before_installation():
    root = Path(__file__).resolve().parents[1]
    assert "cryptg==0.6.1" in (root / "requirements.txt").read_text().splitlines()
    installer = (root / "Storage/obhod_install.sh").read_text()
    assert "aes.cryptg is cryptg" in installer
    assert "cryptg.encrypt_ige" in installer
    assert "native cryptg runtime incomplete; repeat without --skip-deps" in installer


def _runtime_script(path, prelude):
    import sys
    path.write_text(f"#!{sys.executable}\nimport sys\n{prelude}\nexec(sys.argv[sys.argv.index('-c') + 1])\n")
    path.chmod(0o700)
    return path


def _installer_check(installer, runtime, *, dev=False, skip=True, prefix=None):
    import os
    import shlex
    import subprocess
    script = f'''source {shlex.quote(str(installer))}
DEV={int(dev)}
SKIP_DEPS={int(skip)}
PYTHON_BIN={shlex.quote(str(runtime))}
PREFIX={shlex.quote(str(prefix if prefix is not None else installer.parent))}
check_telethon_skip_deps
printf 'validated\\n'
'''
    return subprocess.run(["bash", "-c", script], env={**os.environ, "OBHOD_LIB": "1"}, capture_output=True, text=True, timeout=15)


def test_native_crypto_installer_actual_skip_deps(tmp_path):
    import sys
    root = Path(__file__).resolve().parents[1]
    result = _installer_check(root / "Storage/obhod_install.sh", sys.executable, prefix=tmp_path)
    assert result.returncode == 0, result.stderr
    assert "validated" in result.stdout


def test_skip_deps_rejects_missing_wrong_version_and_python_crypto_shim(tmp_path):
    root = Path(__file__).resolve().parents[1]
    installer = root / "Storage/obhod_install.sh"
    cases = {
        "missing": "sys.modules['cryptg'] = None",
        "wrong-version": "import importlib.metadata as m\nreal = m.version\nm.version = lambda name: '0.5.0' if name == 'cryptg' else real(name)",
        "python-shim": "import cryptg\nreal = cryptg.encrypt_ige\ncryptg.encrypt_ige = lambda *args: real(*args)",
        "wrong-backend": "from telethon.crypto import aes\naes.cryptg = None",
    }
    for name,prelude in cases.items():
        runtime = _runtime_script(tmp_path / name, prelude)
        result = _installer_check(installer, runtime, prefix=tmp_path)
        assert result.returncode != 0, name
        assert "native cryptg runtime incomplete" in result.stderr, (name,result.stderr)
        assert "validated" not in result.stdout
        assert _installer_check(installer, runtime, dev=True, prefix=tmp_path).returncode == 0


def test_stage_native_crypto_validation_failure_rolls_back_fresh_and_existing(tmp_path):
    import os
    import shlex
    import subprocess
    root = Path(__file__).resolve().parents[1]
    installer = root / "Storage/obhod_install.sh"
    runtime = _runtime_script(tmp_path / "bad-runtime", "sys.modules['cryptg'] = None")
    for mode in ("install", "update"):
        fixture = tmp_path / mode
        for directory in ("prefix", "payload/BOT", "state", "bin", "etc"):
            (fixture / directory).mkdir(parents=True)
        prefix, source, state = fixture / "prefix", fixture / "payload", fixture / "state"
        cli, config = fixture / "bin/obhod", fixture / "etc/obhod.env"
        (source / "BOT/telegram.py").write_text("fixture = True\\n")
        (source / "requirements.txt").write_text("cryptg==0.6.1\\n")
        if mode == "update":
            (prefix / "BOT").mkdir()
            (prefix / "BOT/old.py").write_bytes(b"old bot")
            (prefix / "venv/bin").mkdir(parents=True)
            (prefix / "venv/bin/python").write_bytes(b"old runtime")
            cli.write_bytes(b"old cli")
            config.write_bytes(b"old config")
        marker = state / "state.json"
        marker.write_bytes(b"old private state")
        script = f'''source {shlex.quote(str(installer))}
DEV=1
CMD={mode}
PREFIX={shlex.quote(str(prefix))}
PAYLOAD_DIR={shlex.quote(str(source))}
STATE_DIR={shlex.quote(str(state))}
CLI_BIN={shlex.quote(str(cli))}
ENV_FILE={shlex.quote(str(config))}
CONF_DIR={shlex.quote(str(config.parent))}
SERVICE=""
ui_init
prepare_runtime() {{
  TX_RUNTIME="$(mktemp -d "$PREFIX/.obhod-runtime-XXXXXXXX")"
  mkdir -p "$TX_RUNTIME/bin"
  cp {shlex.quote(str(runtime))} "$TX_RUNTIME/bin/python"
  validate_bot_import "$TX_RUNTIME/bin/python" "$1"
}}
prepare_payload
printf 'should not switch\\n'
'''
        result = subprocess.run(["bash","-c",script], env={**os.environ,"OBHOD_LIB":"1"}, capture_output=True,text=True,cwd=fixture,timeout=20)
        assert result.returncode == 1, (mode,result.stderr)
        assert "native cryptg runtime incomplete" in result.stderr
        assert "should not switch" not in result.stdout
        assert marker.read_bytes() == b"old private state"
        assert not list(prefix.glob(".obhod-stage-*")) and not list(prefix.glob(".obhod-runtime-*"))
        if mode == "update":
            assert (prefix / "BOT/old.py").read_bytes() == b"old bot"
            assert (prefix / "venv/bin/python").read_bytes() == b"old runtime"
            assert cli.read_bytes() == b"old cli" and config.read_bytes() == b"old config"
        else:
            assert not (prefix / "BOT").exists() and not (prefix / "venv").exists()
            assert not cli.exists() and not config.exists()
