from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit

import pytest

from BOT import inline, sub_names
from BOT.config import Config, ConfigError, write_env_values
from BOT.panel import PanelError, XrayPanel
from BOT.socks5 import Socks5Config
from BOT.xray import new_inbound
from tests.fakes import make_bot


ADDRESS = "203.0.113.10"
ALIAS = "\u0421\u0435\u0440\u0432\u0435\u0440  \u65e5\u672c 01_A"
ENV = "BOT_TOKEN=1:ABC\nAPI_ID=5\nAPI_HASH=" + "a" * 32 + "\nADMIN_ID=7\nUNRELATED=keep\n"


def configure(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    bot.cfg.env_path.write_text(ENV, encoding="utf-8")
    monkeypatch.delenv("OBHOD_TAG", raising=False)
    monkeypatch.delenv("OBHOD_TAG_AUTO", raising=False)
    return bot


@pytest.mark.parametrize("name", [ALIAS, "Frankfurt-1", "\u6e2c" * 40, "a" * 40, "A\u0301"])
def test_name_is_preserved_in_inline_query_and_payload(name):
    inline.configure("ca" * 32)
    token = inline.token_for("xr_sub_tag", "-")
    query = inline.prefill("xr_sub_tag", "-") + name
    assert inline.parse_query(query) == (token, name)
    assert inline.results_for(query, "bot", lang="en")
    assert inline.value_for(inline.KIND_INPUT, token, -1, query) == name
    assert inline.value_from_payload(token, inline.KIND_INPUT, -1, name) == name


@pytest.mark.parametrize("name", [
    "a" * 41, "[PROXY ON] escaped", "server\nOBHOD_TAG_AUTO=1", "name\x00x", "name\r",
    "name\tprivate", "name\u202e", "name\u200b", "name\u2028", "name\u00a0extra", "name$", "name'",
    "name#", "name\\", "name;", "-starts", "", "    ", "\u0301combining",
])
def test_bad_names_are_rejected_at_inline_and_panel_validation(name, tmp_path, monkeypatch):
    bot = configure(tmp_path, monkeypatch)
    before = bot.cfg.env_path.read_bytes()
    previous = bot.xray.subscription_tag
    assert sub_names.manual_name(name) == ""
    with pytest.raises(inline.InlineError):
        inline.clean_value("xr_sub_tag", name, "ru")
    with pytest.raises(PanelError):
        bot.xray.set_field("xr_sub_tag", "-", name)
    assert bot.xray.subscription_tag == previous
    assert bot.cfg.env_path.read_bytes() == before


def test_inline_user_action_and_process_reload_keep_manual_name_verbatim(tmp_path, monkeypatch):
    bot = configure(tmp_path, monkeypatch)
    inline.configure("ca" * 32)
    query = inline.prefill("xr_sub_tag", "-") + ALIAS
    from telethon.tl import types
    from tests.fakes import FakeEvent

    async def apply():
        event = FakeEvent(query=query, from_id=7, chat_id=7)
        event.peer_type = types.InlineQueryPeerTypeSameBotPM()
        await bot.handle_inline(event)
        picked = FakeEvent(update_type="chosen_inline_result", from_id=7, raw={"chosen_inline_result": {"result_id": event.results[0]["id"], "from": {"id": 7}, "query": query}})
        await bot.on_chosen(picked)

    asyncio.run(apply())
    assert bot.xray.subscription_tag == ALIAS
    assert bot.xray.subscription_tag_auto is False
    assert bot.sent
    saved = bot.cfg.env_path.read_text(encoding="utf-8")
    assert "OBHOD_TAG=" + ALIAS + "\n" in saved
    assert "OBHOD_TAG_AUTO=0\n" in saved
    assert "UNRELATED=keep\n" in saved
    assert "[PROXY " not in saved
    assert bot.input_values("-")["xr_sub_tag"] == ALIAS
    bot.cfg = Config.load(bot.cfg.env_path)
    restored = XrayPanel(bot, bot.control)
    assert restored.subscription_tag == ALIAS
    assert restored.subscription_tag_auto is False
    assert not restored.refresh_hostname_tag("different-host")
    assert restored.subscription_title() == "OBHOD " + ALIAS
    assert bot.cfg.env_path.read_text(encoding="utf-8") == saved


def test_profile_name_prefix_changes_without_truncating_long_alias(tmp_path, monkeypatch):
    bot = configure(tmp_path, monkeypatch)
    alias = "\u65e5" * 40
    bot.xray.set_subscription_tag(alias)
    inbound = new_inbound("vless", 443, "raw", "none")
    inbound.enable = True
    inbound.make_client("owner")
    inbound.socks5 = Socks5Config(enabled=True, host="198.51.100.40", port=1080)
    bot.state.xray.add(inbound)
    body = bot.state.xray.sub_registry(ADDRESS, [], title=bot.xray.subscription_title())
    initial = next(iter(body["entries"].values()))
    assert initial["title"] == "[OFF] OBHOD " + alias
    egress = SimpleNamespace(ip="8.8.8.8", country="NL")
    health = SimpleNamespace(mode="direct", status="down", egress=egress, fallback_enabled=True)
    state = bot.state.xray
    state.update_subscription_route(inbound.id, health)
    refreshed = next(iter(state.sub_registry(ADDRESS, [], title=bot.xray.subscription_title())["entries"].values()))
    assert refreshed["title"] == "[PROXY OFF] \U0001f1f3\U0001f1f1 OBHOD " + alias
    assert len(refreshed["title"]) <= sub_names.MAX_TITLE
    assert refreshed["path"] == initial["path"]
    assert unquote(urlsplit(refreshed["links"][0]).fragment) == refreshed["configs"][0]["remarks"]
    assert json.dumps(state.to_dict(), ensure_ascii=False).find("[PROXY ") < 0
    assert alias in bot.cfg.env_path.read_text(encoding="utf-8")


def test_failure_saving_either_key_keeps_previous_name(tmp_path, monkeypatch):
    bot = configure(tmp_path, monkeypatch)
    bot.xray.set_subscription_tag("Old Name")
    before = bot.cfg.env_path.read_bytes()
    previous = dict(bot.cfg.extra)
    def denied(*args):
        raise OSError("test failure")
    monkeypatch.setattr("BOT.config.os.replace", denied)
    with pytest.raises(PanelError):
        bot.xray.set_subscription_tag("New Name")
    assert bot.xray.subscription_tag == "Old Name"
    assert not bot.xray.subscription_tag_auto
    assert bot.cfg.extra == previous
    assert bot.cfg.env_path.read_bytes() == before
    assert not list(Path(tmp_path).glob(".obhod.env.*.tmp"))


def test_manual_to_automatic_reloads_correctly(tmp_path, monkeypatch):
    bot = configure(tmp_path, monkeypatch)
    bot.xray.set_subscription_tag("Manual Name")
    default = bot.xray.default_subscription_tag
    assert bot.xray.reset_subscription_tag() == default
    assert bot.xray.subscription_tag_auto
    assert "OBHOD_TAG_AUTO=1\n" in bot.cfg.env_path.read_text(encoding="utf-8")
    assert bot.xray.refresh_hostname_tag("new-host")
    assert bot.xray.subscription_tag == "new-host"
    bot.cfg = Config.load(bot.cfg.env_path)
    restored = XrayPanel(bot, bot.control)
    assert restored.subscription_tag_auto


def test_atomic_env_update_preserves_unrelated_lines_and_removes_duplicate_keys(tmp_path):
    path = tmp_path / "obhod.env"
    path.write_text(ENV + "OBHOD_TAG=old\nexport OBHOD_TAG=duplicate\nOBHOD_TAG_AUTO=1\n", encoding="utf-8")
    write_env_values(path, {"OBHOD_TAG": ALIAS, "OBHOD_TAG_AUTO": "0"})
    saved = path.read_text(encoding="utf-8")
    assert saved.count("OBHOD_TAG=") == 1
    assert "OBHOD_TAG=" + ALIAS in saved
    assert "OBHOD_TAG_AUTO=0" in saved
    assert "UNRELATED=keep" in saved
    assert path.stat().st_mode & 0o777 == 0o600
    before = path.read_bytes()
    with pytest.raises(ConfigError):
        write_env_values(path, {"OBHOD_TAG": "new", "OBHOD_TAG_AUTO": "bad\nline"})
    assert path.read_bytes() == before


def test_post_replace_directory_fsync_failure_reports_visible_change_and_keeps_runtime_consistent(tmp_path, monkeypatch):
    from BOT import config, i18n

    bot = configure(tmp_path, monkeypatch)
    bot.xray.set_subscription_tag("Before")
    fsync = config.os.fsync
    calls = []
    def fail_directory(descriptor):
        calls.append(descriptor)
        if len(calls) == 2:
            raise OSError("test directory sync failure")
        return fsync(descriptor)
    monkeypatch.setattr(config.os, "fsync", fail_directory)
    notice = bot.xray.set_field("xr_sub_tag", "-", ALIAS)
    assert notice == i18n.t("XR_SUB_NAME_SET_UNCERTAIN", bot.state.language, name="OBHOD " + ALIAS)
    assert bot.xray.subscription_tag == ALIAS
    assert bot.xray.subscription_save_uncertain
    assert bot.cfg.extra["OBHOD_TAG"] == ALIAS
    assert bot.cfg.extra["OBHOD_TAG_AUTO"] == "0"
    assert "OBHOD_TAG=" + ALIAS + "\n" in bot.cfg.env_path.read_text(encoding="utf-8")
    assert Config.load(bot.cfg.env_path).extra["OBHOD_TAG"] == ALIAS
    assert bot.cfg.env_path.stat().st_mode & 0o777 == 0o600


def test_post_replace_unreadable_file_reports_unconfirmed_not_unchanged(tmp_path, monkeypatch):
    from BOT import config, i18n

    bot = configure(tmp_path, monkeypatch)
    bot.xray.set_subscription_tag("Before")
    old_read = Path.read_text
    fsync = config.os.fsync
    sync_calls = []
    def fail_directory(descriptor):
        sync_calls.append(descriptor)
        if len(sync_calls) == 2:
            raise OSError("test directory sync failure")
        return fsync(descriptor)
    def unreadable(path, *args, **kwargs):
        if path == bot.cfg.env_path and len(sync_calls) >= 2:
            raise OSError("test readback failure")
        return old_read(path, *args, **kwargs)
    monkeypatch.setattr(config.os, "fsync", fail_directory)
    monkeypatch.setattr(Path, "read_text", unreadable)
    with pytest.raises(PanelError) as error:
        bot.xray.set_field("xr_sub_tag", "-", ALIAS)
    assert str(error.value) == i18n.t("XR_SUB_NAME_SAVE_UNCONFIRMED", bot.state.language)
    assert bot.xray.subscription_tag == "Before"
    assert "OBHOD_TAG=" + ALIAS + "\n" in old_read(bot.cfg.env_path, encoding="utf-8")
    assert bot.xray.subscription_save_uncertain
