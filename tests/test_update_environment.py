from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest

from BOT.shell import LocalShell
from BOT.update import Updater, clean_output, command_environment


def test_staged_environment_keeps_tooling_and_only_approved_pip_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOT_TOKEN", "synthetic-bot-token")
    monkeypatch.setenv("OBHOD_ADMIN_ID", "123")
    monkeypatch.setenv("TELEGRAM_API_HASH", "synthetic-telegram-hash")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-api-key")
    monkeypatch.setenv("PYTHONPATH", "/fixture/untrusted")
    monkeypatch.setenv("LD_PRELOAD", "/fixture/untrusted.so")
    monkeypatch.setenv("PIP_INDEX_URL", "https://fixture:synthetic-pip-password@example.invalid/simple")
    monkeypatch.setenv("HTTPS_PROXY", "https://fixture:synthetic-proxy-password@example.invalid")
    for profile in ("python", "pip", "git", "fetch"):
        environment = command_environment(profile)
        assert not any(key in environment for key in ("BOT_TOKEN", "OBHOD_ADMIN_ID", "TELEGRAM_API_HASH", "OPENAI_API_KEY", "PYTHONPATH", "LD_PRELOAD"))
        assert environment["PATH"]
    assert command_environment("pip")["PIP_INDEX_URL"] == os.environ["PIP_INDEX_URL"]
    assert "PIP_INDEX_URL" not in command_environment("python")
    assert "HTTPS_PROXY" not in command_environment("python")


def test_actual_staged_import_uses_candidate_cwd_and_no_inherited_secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(LocalShell, "escalated", property(lambda self: False))
    monkeypatch.setenv("BOT_TOKEN", "synthetic-bot-token")
    monkeypatch.setenv("PIP_INDEX_URL", "https://fixture:synthetic-pip-password@example.invalid/simple")
    monkeypatch.setenv("PYTHONPATH", "/fixture/untrusted")
    root = tmp_path / "candidate"
    package = root / "BOT"
    package.mkdir(parents=True)
    (package / "__init__.py").touch()
    (package / "main.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "assert 'BOT_TOKEN' not in os.environ\n"
        "assert 'PIP_INDEX_URL' not in os.environ\n"
        "assert 'PYTHONPATH' not in os.environ\n"
        "assert Path.cwd() == Path(__file__).parent.parent\n"
        "Path('imported').write_text('fixture')\n"
    )
    updater = Updater(shell=LocalShell(root=root), root=root)
    assert asyncio.run(updater._verify_runtime(sys.executable, root))
    assert (root / "imported").read_text() == "fixture"


def test_explicit_local_shell_environment_does_not_mutate_parent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(LocalShell, "escalated", property(lambda self: False))
    monkeypatch.setenv("BOT_TOKEN", "synthetic-bot-token")
    shell = LocalShell(root=tmp_path)
    out = asyncio.run(shell.run_argv(
        [sys.executable, "-c", "import os; assert 'BOT_TOKEN' not in os.environ; print('ok')"],
        environment=command_environment("python"), cwd=str(tmp_path), timeout=5,
    ))
    assert out.code == 0 and out.text == "ok"
    assert os.environ["BOT_TOKEN"] == "synthetic-bot-token"



def test_update_output_redacts_url_credentials_and_known_environment_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOT_TOKEN", "synthetic-bot-token")
    monkeypatch.setenv("PIP_INDEX_URL", "https://fixture:synthetic-pip-password@example.invalid/simple")
    output = clean_output("failed https://fixture-user:fixture-password@example.invalid/path synthetic-bot-token synthetic-pip-password")
    assert "fixture-user" not in output
    assert "fixture-password" not in output
    assert "synthetic-bot-token" not in output
    assert "synthetic-pip-password" not in output
    assert "example.invalid/path" in output
