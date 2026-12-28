from __future__ import annotations

import importlib.util
import io
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("obhod_setup", ROOT / "Storage" / "obhod_setup.py")


def load() -> Any:
    assert SPEC is not None and SPEC.loader is not None
    module = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(module)
    return module


setup = load()


class _FakeStream:
    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return 0


def test_the_glyphs_come_from_codepoints_not_from_the_source() -> None:
    source = (ROOT / "Storage" / "obhod_setup.py").read_text(encoding="utf-8")
    for name, code in (("tl", "256d"), ("br", "256f"), ("check", "2714"), ("radio_on", "25c9"), ("rail", "2503")):
        assert getattr(setup.g, name) == chr(int(code, 16))
        assert getattr(setup.g, name) not in source


def test_paint_respects_the_color_switch() -> None:
    setup.COLOR = True
    painted = setup.paint("x", setup.theme.good)
    assert painted.startswith("\033[38;2;160;198;238m") and painted.endswith("\033[0m")
    setup.COLOR = False
    assert setup.paint("x", setup.theme.good) == "x"


def test_the_terminal_theme_uses_the_requested_cold_rgb_palette() -> None:
    assert setup.palette.bg_darkest == (12, 18, 48)
    assert setup.palette.accent == (88, 98, 196)
    assert setup.palette.neon == (96, 176, 255)
    assert setup.fg(setup.palette.neon) == "38;2;96;176;255"
    assert setup.bg(setup.palette.bg_darkest) == "48;2;12;18;48"
    setup.COLOR = True
    line = setup.frame_line("operator", 44)
    assert "\033[48;2;12;18;48m" in line
    assert "\033[38;2;124;146;224m" in line
    setup.COLOR = False


def test_the_shell_installer_uses_the_same_cold_palette() -> None:
    source = (ROOT / "Storage" / "obhod_install.sh").read_text(encoding="utf-8")
    assert "38;5;" not in source
    assert "\033[1;31m" not in source
    assert "38;2;96;176;255" in source
    assert "48;2;12;18;48" in source


def test_the_width_stays_inside_the_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup, "term_size", lambda: (200, 40))
    assert setup.width() == setup.MAX_WIDTH
    monkeypatch.setattr(setup, "term_size", lambda: (30, 20))
    assert setup.width() == 28
    monkeypatch.setattr(setup, "term_size", lambda: (20, 20))
    assert setup.width() == setup.MIN_WIDTH


def test_clip_counts_visible_letters_and_preserves_ansi() -> None:
    setup.COLOR = True
    text = setup.paint("abcdef", "1")
    clipped = setup.clip(text, 4)
    assert setup.vlen(clipped) == 4
    assert "\033[1m" in clipped and clipped.endswith("\033[0m")
    assert "\033[" in setup.clip(text, 10)
    setup.COLOR = False


def test_wrap_keeps_the_frame_aligned() -> None:
    setup.COLOR = True
    long_line = "word " * 40
    lines = setup.wrap(long_line, 30)
    assert all(setup.vlen(item) <= 30 for item in lines)
    assert len(lines) > 1
    setup.COLOR = False


def test_wide_terminal_glyphs_keep_cells_aligned() -> None:
    wide = chr(int("4e2d", 16))
    setup.COLOR = True
    assert setup.vlen(wide * 2) == 4
    clipped = setup.clip(wide * 3, 5)
    assert setup.vlen(clipped) == 5
    assert clipped.endswith(setup.g.dots)
    setup.COLOR = False


def test_terminal_controls_are_not_rendered_from_field_values() -> None:
    value = "/tmp/\x1b[2Junsafe"
    field = setup.Field("PREFIX", "prefix", False, value)
    assert field.check() == "contains a forbidden character"
    assert setup.ANSI_RE.sub("", field.shown()) == "/tmp/unsafe"


def test_a_panel_draws_a_closed_frame(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup, "width", lambda: 44)
    setup.COLOR = False
    setup.panel("title", ["a", "b" * 80], 44)
    out = capsys.readouterr().out.splitlines()
    body = [line for line in out if line]
    assert body[0].startswith(setup.g.tl) and body[-1].startswith(setup.g.bl)
    assert all(setup.vlen(line) == 44 for line in body)


def test_a_narrow_menu_fits_the_available_terminal_cells(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup, "term_size", lambda: (30, 20))
    setup.COLOR = False
    menu = setup.Menu("Control Center", ["Quick Install / Self-Heal", "Custom / Advanced Setup"], subtitle="Choose an action and confirm it with Enter.")
    assert all(setup.vlen(line) == 28 for line in menu._draw_lines())


def test_the_secrets_are_masked() -> None:
    assert setup.mask_secret("BOT_TOKEN", "123456:ABCDEF") == "123456:****"
    assert setup.mask_secret("API_HASH", "0123456789abcdef") == "****"
    assert setup.mask_secret("API_HASH", "short") == "****"
    assert setup.mask_secret("API_HASH", "") == "missing"


def test_the_field_rules_match_the_bot() -> None:
    assert setup.Field("BOT_TOKEN", "t", True, "123456:ABC").check() == "must look like 123456:ABC-DEF"
    assert setup.Field("BOT_TOKEN", "t", True, "123456:" + "A" * 30).check() == ""
    assert setup.Field("API_ID", "i", False, "0").check() == "must be a positive number"
    assert setup.Field("API_HASH", "h", True, "zz").check() == "must be 32 hex characters"
    assert setup.Field("PREFIX", "p", False, "relative/path").check() == "must be an absolute path starting with /"
    assert setup.Field("OTHER", "o", False, "a=b").check() == "contains a forbidden character"
    assert setup.Field("ADMIN_ID", "a", False, "7").check() == ""


def test_all_cli_flags_are_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    for flag in ("--help", "-h", "--dry-run", "--yes", "--prefix=/opt/obhod", "--skip-deps", "install"):
        code = setup.main([flag])
        out = capsys.readouterr().out
        assert code == 2
        assert "command-line flags are not supported" in out
        assert "Storage/obhod_setup.py" in out


def test_key_reader_handles_ssh_csi_ss3_split_packets_and_crlf() -> None:
    chunks = [
        b"\x1b",
        b"[",
        b"B",
        b"\x1bOA",
        b"\x1b",
        b"[1;5",
        b"C",
        b"\x1bOD",
        b"\x1b[99;2~",
        b"\x1b[B\x1b[B \r\n",
    ]
    it = iter(chunks)
    reader = setup.KeyReader(0, read_fn=lambda _n: next(it, b""), wait_fn=lambda _t: True)
    seen = [reader.read() for _ in range(9)]
    assert seen == ["down", "up", "right", "left", "noop", "down", "down", "space", "enter"]


def test_key_reader_returns_esc_when_no_followup_bytes_arrive() -> None:
    chunks = iter([b"\x1b"])
    reader = setup.KeyReader(0, read_fn=lambda _n: next(it, b"") if (it := chunks) else b"", wait_fn=lambda _t: False)
    assert reader.read() == "esc"


def test_the_menu_supports_arrows_space_and_enter(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    menu = setup.Menu("pick", ["one", "two", "three"])
    keys = iter(["down", "down", "space", "up", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", True)
    assert menu.ask(0) == 2
    setup.COLOR = False
    capsys.readouterr()


def test_check_menu_toggles_with_space_and_confirms_with_enter(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    check = setup.CheckMenu(
        "options",
        [
            setup.CheckOption("dry_run", "Dry run", "desc", False),
            setup.CheckOption("skip_deps", "Skip deps", "desc", False),
        ],
    )
    keys = iter(["space", "down", "space", "up", "space", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", True)
    picked = check.ask()
    assert picked == {"dry_run": False, "skip_deps": True}
    setup.COLOR = False
    capsys.readouterr()


def test_field_editor_edits_with_space_and_validates_on_enter(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    fields = [
        setup.Field("PREFIX", "app prefix", False, "/opt/obhod"),
        setup.Field("ADMIN_ID", "admin id", False, ""),
    ]
    editor = setup.FieldEditor("paths", fields)
    keys = iter(["down", "space", "4", "2", "enter", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", True)
    assert editor.ask() is True
    assert fields[1].value == "42"
    setup.COLOR = False
    capsys.readouterr()


def test_field_editor_masks_live_secret_input() -> None:
    token = "123456:" + "A" * 30
    editor = setup.FieldEditor("credentials", [setup.Field("BOT_TOKEN", "token", True, token)])
    editor.draft = token
    preview = setup.ANSI_RE.sub("", editor._edit_preview(editor.fields[0]))
    assert token[:6] not in preview
    assert setup.g.bullet * 4 in preview


def test_field_editor_can_clear_a_changed_value_without_erasing_an_untouched_secret(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    editable = setup.Field("OTHER", "label", False, "old")
    editor = setup.FieldEditor("fields", [editable])
    keys = iter(["space", "ctrl_u", "enter", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", True)
    assert editor.ask() is True
    assert editable.value == ""

    token = "123456:" + "A" * 30
    secret = setup.Field("BOT_TOKEN", "token", True, token)
    protected = setup.FieldEditor("credentials", [secret])
    keys = iter(["space", "enter", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    assert protected.ask() is True
    assert secret.value == token
    capsys.readouterr()


def test_menu_remains_interactive_without_color(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    menu = setup.Menu("actions", ["One", "Two"])
    keys = iter(["down", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", False)
    assert menu.ask() == 1
    capsys.readouterr()


def test_check_menu_remains_interactive_without_color(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    check = setup.CheckMenu("options", [setup.CheckOption("safe", "Safe", "desc", False)])
    keys = iter(["space", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", False)
    assert check.ask() == {"safe": True}
    capsys.readouterr()


def test_empty_interaction_models_fail_closed() -> None:
    assert setup.Menu("empty", []).ask() == -1
    assert setup.CheckMenu("empty", []).ask() == {}
    assert setup.FieldEditor("empty", []).ask() is True


def test_the_menu_cancels_with_esc(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    menu = setup.Menu("pick", ["one", "two"])
    monkeypatch.setattr(setup, "read_key", lambda stream: "esc")
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", True)
    assert menu.ask(0) == -1
    setup.COLOR = False
    capsys.readouterr()


def test_interactive_wizard_dry_run_never_touches_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    env_file = tmp_path / "obhod.env"
    keys = iter(
        [
            "down",
            "down",
            "down",
            "down",
            "enter",
            "space",
            "down",
            "down",
            "space",
            "enter",
            "down",
            "space",
            "ctrl_u",
            *list(str(env_file)),
            "enter",
            "enter",
            "space",
            *list("123456:" + "A" * 30),
            "enter",
            "down",
            "space",
            *list("12345"),
            "enter",
            "down",
            "space",
            *list("0123456789abcdef0123456789abcdef"),
            "enter",
            "down",
            "space",
            *list("777000"),
            "enter",
            "enter",
            "enter",
        ]
    )
    monkeypatch.setattr(setup, "read_key", lambda stream: next(keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", True)
    done = setup.main([])
    setup.COLOR = False
    out = capsys.readouterr().out
    assert done == 0
    assert not env_file.exists()
    assert "dry run" in out
    assert setup.g.tl in out


def test_full_wipe_nuke_requires_explicit_confirmation_and_supports_preview(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cancel_keys = iter(["end", "enter", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(cancel_keys))
    monkeypatch.setattr(setup, "has_tty", lambda: True)
    monkeypatch.setattr(setup, "tty_stream", lambda: _FakeStream())
    monkeypatch.setattr(setup, "fd_is_tty", lambda fd: True)
    monkeypatch.setattr(setup, "COLOR", True)
    assert setup.main([]) == 130
    capsys.readouterr()

    preview_keys = iter(["end", "enter", "down", "down", "space", "enter"])
    monkeypatch.setattr(setup, "read_key", lambda stream: next(preview_keys))
    assert setup.main([]) == 0
    setup.COLOR = False
    out = capsys.readouterr().out
    assert "nuke" in out
    assert "dry run" in out


def test_a_missing_sudo_does_not_crash_the_checks(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(setup.os, "geteuid", lambda: 1000)
    screen = setup.Setup()
    ok, note = screen.check_root()
    assert ok is False
    assert "sudo" in note


def test_setup_banner_and_preflight_feature_both_xray_and_freeturn(capsys: pytest.CaptureFixture[str]) -> None:
    setup.COLOR = False
    screen = setup.Setup()
    screen.dev = True
    screen.skip_deps = True
    screen.banner()
    assert screen.run_checks() is True
    out = capsys.readouterr().out
    assert "Xray-core & FreeTurn" in out
    assert "xray-core" in out
    assert "freeturn" in out

    capsys.readouterr()


def test_the_installer_is_looked_up_next_to_the_script() -> None:
    installer = (ROOT / "Storage" / "obhod_install.sh").resolve()
    assert installer.is_file()
    assert (Path(setup.__file__).resolve().parent / "obhod_install.sh").resolve() == installer


def test_the_banner_and_summary_render(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup, "width", lambda: 64)
    screen = setup.Setup()
    screen.banner()
    screen.summary_bar()
    out = capsys.readouterr().out
    assert "OBHOD" in out
    assert "/opt/obhod" in out
    assert setup.g.tl in out


def fixture_credentials():
    return {"BOT_TOKEN": "123456:" + "A" * 30, "API_ID": "42", "API_HASH": "b" * 32, "ADMIN_ID": "1000"}


@pytest.mark.parametrize("action,purge", [("install", False), ("reinstall", True)])
def test_tui_credentials_are_only_passed_into_transactional_installer(monkeypatch, tmp_path, capsys, action, purge):
    old = fixture_credentials()
    environment = tmp_path / "obhod.env"
    previous = "\n".join(f"{key}={value}" for key, value in old.items()) + "\nCUSTOM=preserve\n"
    environment.write_text(previous)
    new = {**old, "BOT_TOKEN": "123456:" + "Z" * 30, "ADMIN_ID": "2000"}
    for key, value in new.items():
        monkeypatch.setenv(setup.INSTALL_OVERRIDES[key], value)
    wizard = setup.Setup()
    wizard.env_file = str(environment)
    wizard.state_dir = str(tmp_path / "state")
    wizard.action = action
    wizard.purge_all = purge
    wizard.keep_creds = not purge
    monkeypatch.setattr(setup, "has_tty", lambda: False)
    monkeypatch.setattr(setup, "COLOR", False)
    monkeypatch.setattr(wizard, "banner", lambda: None)
    monkeypatch.setattr(wizard, "ask_action", lambda: True)
    monkeypatch.setattr(wizard, "ask_options", lambda: True)
    monkeypatch.setattr(wizard, "ask_paths", lambda: True)
    monkeypatch.setattr(wizard, "run_checks", lambda: True)
    monkeypatch.setattr(wizard, "review", lambda: "go")
    monkeypatch.setattr(setup, "probe_bot_inline", lambda *_: pytest.fail("noninteractive bot probe"))
    monkeypatch.setattr(setup.FieldEditor, "ask", lambda *_: pytest.fail("noninteractive prompt"))
    seen = {}
    class FailedInstaller:
        def __init__(self, args, **kwargs):
            seen.update(args=args, env=kwargs["env"])
            assert environment.read_text() == previous
            self.stdout = io.StringIO("fixture activation failure\n")
        def wait(self):
            return 1
    monkeypatch.setattr(setup.subprocess, "Popen", FailedInstaller)
    assert wizard.run() == 1
    assert environment.read_text() == previous
    assert all(seen["env"][setup.INSTALL_OVERRIDES[key]] == val for key, val in new.items())
    assert ("--purge-all" in seen["args"]) is purge
    assert not any(val in " ".join(seen["args"]) for val in (new["BOT_TOKEN"], new["API_HASH"]))
    output = capsys.readouterr().out
    assert new["BOT_TOKEN"] not in output and new["API_HASH"] not in output


def test_tui_update_inherits_no_credential_overrides_and_uninstall_never_purges(monkeypatch, tmp_path):
    for name in setup.CREDENTIAL_NAMES:
        monkeypatch.setenv(name, "fixture-secret")
        monkeypatch.setenv(setup.INSTALL_OVERRIDES[name], "fixture-secret")
    wizard = setup.Setup()
    for action in ("update", "status", "service", "uninstall", "nuke"):
        wizard.action = action
        env = wizard.installer_environment()
        assert not any(name in env for name in (*setup.CREDENTIAL_NAMES, *setup.INSTALL_OVERRIDES.values()))
    wizard.action = "uninstall"
    wizard.purge_all = True
    state = tmp_path / "state"
    state.mkdir()
    (state / "keep").write_text("state")
    config = tmp_path / "config"
    config.write_text("credentials")
    wizard.state_dir, wizard.env_file = str(state), str(config)
    monkeypatch.setattr(setup, "COLOR", False)
    class GoodInstaller:
        def __init__(self, args, **kwargs):
            assert "--purge-all" not in args
            self.stdout = io.StringIO("fixture complete\n")
        def wait(self):
            return 0
    monkeypatch.setattr(setup.subprocess, "Popen", GoodInstaller)
    assert wizard.run_installer() == 0
    assert (state / "keep").read_text() == "state" and config.read_text() == "credentials"


def test_tui_saved_env_is_nofollow_and_explicit_override_wins(monkeypatch, tmp_path):
    old = fixture_credentials()
    cfg = tmp_path / "obhod.env"
    cfg.write_text("\n".join(f'export {key}="{value}"' for key, value in old.items()) + "\n")
    wizard = setup.Setup()
    wizard.env_file = str(cfg)
    monkeypatch.setattr(setup, "has_tty", lambda: False)
    monkeypatch.setattr(setup, "probe_bot_inline", lambda *_: pytest.fail("unexpected network probe"))
    for name in (*setup.CREDENTIAL_NAMES, *setup.INSTALL_OVERRIDES.values()):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OBHOD_INSTALL_ADMIN_ID", "3333")
    assert wizard.read_credentials()
    assert wizard.credentials == {**old, "ADMIN_ID": "3333"}
    alias = tmp_path / "alias"
    alias.symlink_to(cfg)
    wizard.env_file = str(alias)
    assert wizard.read_env_file() == {}
    alias.unlink()
    alias.hardlink_to(cfg)
    wizard.env_file = str(cfg)
    assert wizard.read_env_file() == {}
    alias.unlink()
    wizard.purge_all = True
    wizard.keep_creds = False
    assert not wizard.read_credentials()
    assert wizard.credentials["BOT_TOKEN"] == ""


def test_tui_noninteractive_without_explicit_intent_does_not_run(monkeypatch):
    for name in setup.INSTALL_OVERRIDES.values():
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(setup, "has_tty", lambda: False)
    wizard = setup.Setup()
    monkeypatch.setattr(wizard, "run_installer", lambda: pytest.fail("implicit installer run"))
    assert wizard.run() == 2


def test_quick_self_heal_prefers_saved_credentials_to_ambient_aliases(monkeypatch, tmp_path):
    saved = fixture_credentials()
    cfg = tmp_path / "obhod.env"
    cfg.write_text("\n".join(f"{key}={value}" for key, value in saved.items()) + "\n")
    wizard = setup.Setup()
    wizard.env_file = str(cfg)
    monkeypatch.setattr(setup, "has_tty", lambda: False)
    for name in setup.INSTALL_OVERRIDES.values():
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BOT_TOKEN", "987654:" + "C" * 30)
    monkeypatch.setenv("ADMIN_ID", "3333")
    assert wizard.read_credentials() and wizard.credentials == saved
    monkeypatch.setenv("OBHOD_INSTALL_ADMIN_ID", "4444")
    assert wizard.read_credentials() and wizard.credentials == {**saved, "ADMIN_ID": "4444"}
    cfg.write_text(cfg.read_text() + "BOT_TOKEN=123456:" + "D" * 30 + "\n")
    assert wizard.read_env_file() == {}
    assert setup.Field("API_HASH", "hash", True, "b" * 32 + "\n").check()
