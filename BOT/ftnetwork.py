from __future__ import annotations

import asyncio
import copy
import logging
import time
from typing import Any

from . import ftscreens, inline, network_input
from .freeturn import FtConfig, FtControl, FtError, verified_proxy_endpoint
from .socks5 import Socks5Config, Socks5Error
from .store import StoreError

log = logging.getLogger("obhod.freeturn.network")


class FtNetworkMixin:
    def network_context(self) -> str:
        return f"ft:socks5:{self.network_edit}" if self.network_edit else ""

    def clear_network_draft(self) -> None:
        context = self.network_context()
        if context:
            inline.revoke_context(context)
        self.network_edit = ""
        self.network_deadline = 0.0
        self.network_draft = None

    async def network_config(self, *, discover: bool = False) -> FtConfig:
        if not self.state.installed and not discover:
            return copy.deepcopy(self.draft)
        try:
            probe = getattr(self.control, "network_probe", None)
            if isinstance(self.control, FtControl):
                remote = await probe(self.state.config.socks5) if callable(probe) else await self.control.probe(self.state.config.socks5)
            else:
                remote = await probe() if callable(probe) else await self.control.probe()
            if not remote.installed:
                if discover and not self.state.installed:
                    return copy.deepcopy(self.draft)
                raise FtError("the installed plan could not be verified", "not_installed")
        except Exception:
            self.state.egress_status = {"mode": "mismatch", "ready": False}
            if self.state.config.egress == "proxy":
                await self.ensure_network_consistency()
            raise FtError("the current plan route could not be verified", "socks5_invalid") from None
        merged = self.merge_remote_proxy(remote, self.state.config.socks5)
        self.state.installed = merged.installed
        self.state.running = merged.running
        self.state.egress_status = copy.deepcopy(merged.egress_status)
        if callable(probe):
            self.state.listening = merged.listening
            self.state.listen_ports = list(merged.listen_ports)
        await self.ensure_network_consistency()
        return copy.deepcopy(merged.config)

    def _expire_network_draft(self, edit: str) -> None:
        if self.network_edit == edit and not self.network_pending:
            self.clear_network_draft()

    def active_network_input(self, ctx: str) -> bool:
        if self.network_edit and self.network_deadline <= time.monotonic():
            self._expire_network_draft(self.network_edit)
            return False
        return bool(self.network_edit and self.network_draft is not None and ctx == self.network_context())

    def network_screen(self, *, error: str = "", notice: str = "") -> Any:
        address = str(getattr(self.bot, "current_egress_ip", "") or "")
        return ftscreens.network_screen(self.view(error=error, notice=notice), address=address)

    def network_settings(self, *, error: str = "", notice: str = "", auth: bool = False) -> Any:
        if self.network_draft is None:
            return self.network_screen(error=self.tr()("XR_SOCKS5_STALE"))
        return ftscreens.socks5_settings_screen(
            self.view(error=error, notice=notice), self.network_draft, auth=auth, context=self.network_context(),
        )

    async def network_action(self, chat_id: int, msg_id: int, action: str = "", edit: str = "") -> None:
        t = self.tr()
        if self.network_pending:
            await self.busy(chat_id, msg_id, t("XR_SOCKS5_TESTING"))
            return
        if action in {"", "open"}:
            self.clear_network_draft()
            await self.render(chat_id, msg_id, self.network_screen())
            return
        if action in {"fallback-on", "fallback-off"} and not edit:
            if not self.state.config.socks5.enabled:
                await self.render(chat_id, msg_id, self.network_screen(error=t("XR_SOCKS5_STALE")))
                return
            self.clear_network_draft()
            self.network_pending = True
            try:
                await self.busy(chat_id, msg_id, t("XR_SOCKS5_TESTING"))
                updated = await network_input.finish_transaction(self.set_network_fallback(action == "fallback-on"))
                await self.render(chat_id, msg_id, self.network_screen(
                    notice=t("XR_SOCKS5_FALLBACK_SAVED") if updated else "", error="" if updated else t("FT_NETWORK_APPLY_FAILED"),
                ))
            finally:
                self.network_pending = False
            return
        if action == "direct":
            self.clear_network_draft()
            mode = self.state.egress_status.get("mode")
            ready = self.state.egress_status.get("ready") is True
            if self.state.config.egress == "direct" and (not self.state.installed or mode == "direct" and ready):
                await self.render(chat_id, msg_id, self.network_screen())
                return
            candidate = copy.deepcopy(self.state.config.socks5)
            candidate.enabled = False
            candidate.active_mode = ""
            await self.commit_network(chat_id, msg_id, candidate)
            return
        if action == "socks5" and not edit:
            self.clear_network_draft()
            try:
                plan = await self.network_config()
            except FtError:
                await self.render(chat_id, msg_id, self.network_screen(error=t("FT_NETWORK_APPLY_FAILED")))
                return
            if plan.method != "systemd" or plan.backend != "new":
                await self.render(chat_id, msg_id, self.network_screen(error=t("FT_NETWORK_UNSUPPORTED")))
                return
            self.network_edit = network_input.new_edit_id()
            self.network_deadline = time.monotonic() + network_input.EDIT_TTL
            try:
                asyncio.get_running_loop().call_later(network_input.EDIT_TTL, self._expire_network_draft, self.network_edit)
            except RuntimeError:
                pass
            self.network_draft = copy.deepcopy(plan.socks5)
            self.network_draft.enabled = True
            await self.render(chat_id, msg_id, self.network_settings())
            return
        if not edit or self.network_edit != edit or not self.active_network_input(self.network_context()):
            await self.render(chat_id, msg_id, self.network_screen(error=t("XR_SOCKS5_STALE")))
            return
        if action == "cancel":
            self.clear_network_draft()
            await self.render(chat_id, msg_id, self.network_screen())
        elif action in {"socks5", "auth"}:
            await self.render(chat_id, msg_id, self.network_settings(auth=action == "auth"))
        elif action == "clear-auth":
            self.network_draft.username = ""
            self.network_draft.password = ""
            self.network_draft.udp_supported = None
            await self.render(chat_id, msg_id, self.network_settings(notice=t("FT_SOCKS_CREDENTIALS_CLEARED")))
        elif action in {"fallback-on", "fallback-off"}:
            self.network_draft.fallback_enabled = action == "fallback-on"
            self.network_draft.active_mode = ""
            await self.render(chat_id, msg_id, self.network_settings(notice=t("XR_SOCKS5_DRAFT_UPDATED")))
        elif action == "save":
            candidate = copy.deepcopy(self.network_draft)
            candidate.active_mode = ""
            await self.commit_network(chat_id, msg_id, candidate)
        else:
            await self.render(chat_id, msg_id, self.network_screen(error=t("XR_SOCKS5_STALE")))

    async def apply_network_input(self, chat_id: int, ident: str, ctx: str, value: str) -> None:
        if not self.active_network_input(ctx):
            await self.send(chat_id, self.network_screen(error=self.tr()("XR_SOCKS5_STALE")))
            return
        if self.network_pending:
            await self.send(chat_id, ftscreens.busy_screen(self.tr()("XR_SOCKS5_TESTING"), self.tr().language))
            return
        auth = ident.endswith(("_username", "_pass"))
        if not value:
            await self.send(chat_id, self.network_settings(auth=auth))
            return
        try:
            self.network_draft = network_input.settings_input(self.network_draft, ident, value)
        except (Socks5Error, UnicodeError, ValueError, TypeError):
            await self.send(chat_id, self.network_settings(error=self.tr()("FT_SOCKS_INVALID_SETTINGS"), auth=auth))
            return
        await self.send(chat_id, self.network_settings(notice=self.tr()("XR_SOCKS5_DRAFT_UPDATED"), auth=auth))

    async def commit_network(self, chat_id: int, msg_id: int, candidate: Socks5Config) -> None:
        if self.network_pending:
            return
        t = self.tr()
        self.network_pending = True
        try:
            await self.busy(chat_id, msg_id, t("XR_SOCKS5_TESTING"))
            error, udp_warning = await network_input.finish_transaction(self._commit_network_config(copy.deepcopy(candidate)))
            if error:
                rich = self.network_settings(error=t(error)) if candidate.enabled else self.network_screen(error=t(error))
                await self.render(chat_id, msg_id, rich)
                return
            self.clear_network_draft()
            if not self.state.installed:
                notice = t("FT_NETWORK_STAGED")
            else:
                notice = t("XR_SOCKS5_CONNECTED" if candidate.enabled else "XR_SOCKS5_DIRECT_SAVED")
            if udp_warning:
                notice = t("FT_SOCKS_UDP_BLOCKED" if self.state.installed else "FT_NETWORK_STAGED_UDP")
            await self.render(chat_id, msg_id, self.network_screen(notice=notice))
        finally:
            self.network_pending = False
            if self.network_edit and self.network_deadline <= time.monotonic():
                self._expire_network_draft(self.network_edit)

    def _set_local_egress(self, plan: FtConfig, status: dict[str, Any] | None = None) -> None:
        self.state.config.egress = plan.egress
        self.state.config.socks5 = copy.deepcopy(plan.socks5)
        self.draft.egress = plan.egress
        self.draft.socks5 = copy.deepcopy(plan.socks5)
        if status is not None:
            self.state.egress_status = dict(status)
        self.bot.state.freeturn = self.state

    def _persist_network(self) -> bool:
        try:
            self.bot.save()
            return True
        except (StoreError, OSError):
            log.warning("FreeTurn network state could not be persisted")
            return False

    async def _apply_network_live(self, plan: FtConfig) -> dict[str, Any]:
        set_egress = getattr(self.control, "set_egress", None)
        if not callable(set_egress):
            raise FtError("the network route operation is unavailable", "socks5_invalid")
        status = await set_egress(plan)
        expected = plan.effective_egress
        if not isinstance(status, dict) or (expected == "off" and status.get("mode") != "blocked") or (
            expected != "off" and (status.get("mode") != expected or status.get("ready") is not True)
        ) or (expected == "direct" and plan.egress == "proxy" and status.get("ipv4_only") is not True) or (expected == "proxy" and not verified_proxy_endpoint(status, plan.socks5)):
            raise FtError("the network route state could not be verified", "socks5_invalid")
        return status

    @staticmethod
    def _network_failure(error: Exception) -> str:
        if isinstance(error, FtError):
            if error.code == "conntrack_unavailable":
                return "FT_CODE_CONNTRACK_UNAVAILABLE"
            if error.code == "policy_conflict":
                return "FT_CODE_POLICY_CONFLICT"
        return "FT_NETWORK_APPLY_FAILED"

    async def _commit_network_config(self, candidate: Socks5Config) -> tuple[str, bool]:
        live = bool(self.state.installed)
        try:
            plan = await self.network_config()
        except FtError:
            return "FT_NETWORK_MISMATCH" if self.state.egress_status.get("mode") == "mismatch" else "FT_NETWORK_APPLY_FAILED", False
        previous = copy.deepcopy(plan)
        previous.egress = self.state.config.egress
        previous.socks5 = copy.deepcopy(self.state.config.socks5)
        previous_status = copy.deepcopy(self.state.egress_status)
        plan.egress = "proxy" if candidate.enabled else "direct"
        plan.socks5 = candidate
        try:
            plan.check_egress()
        except (FtError, Socks5Error, ValueError, TypeError):
            return "FT_SOCKS_INVALID_SETTINGS", False
        if candidate.enabled:
            try:
                udp_supported = await self._socks5_probe(candidate, udp_associate=True, timeout=5.0)
                candidate.udp_supported = udp_supported is True
            except (Socks5Error, OSError, ValueError, TypeError):
                return "FT_NETWORK_MISMATCH" if self.state.egress_status.get("mode") == "mismatch" else "FT_SOCKS_TEST_FAILED", False
        warning = bool(candidate.enabled and candidate.udp_supported is False)
        if not live:
            self._set_local_egress(plan)
            if not self._persist_network():
                self._set_local_egress(previous, previous_status)
                self._persist_network()
                return "XR_SOCKS5_SAVE_FAILED", False
            self.note("network", "ok")
            return "", warning
        if not candidate.enabled:
            self._set_local_egress(plan)
            if not self._persist_network():
                self._set_local_egress(previous, previous_status)
                self._persist_network()
                return "XR_SOCKS5_SAVE_FAILED", False
            try:
                status = await self._apply_network_live(plan)
            except (FtError, OSError, ValueError, TypeError) as exc:
                return await self._recover_from_direct(previous, self._network_failure(exc)), False
            self.state.egress_status = status
            if not self._persist_network():
                return await self._recover_from_direct(previous, "XR_SOCKS5_SAVE_FAILED"), False
            self.note("network", "ok")
            return "", False
        try:
            status = await self._apply_network_live(plan)
        except (FtError, OSError, ValueError, TypeError) as exc:
            outcome = await self._restore_network_live(previous)
            return outcome or self._network_failure(exc), False
        self._set_local_egress(plan, status)
        if self._persist_network():
            self.note("network", "ok")
            return "", warning
        if previous.egress == "direct":
            self._set_local_egress(previous, previous_status)
            if not self._persist_network():
                self._set_local_egress(plan, status)
                return "XR_SOCKS5_SAVE_FAILED", False
            outcome = await self._restore_network_live(previous)
            if not outcome:
                self._persist_network()
            return outcome or "XR_SOCKS5_SAVE_FAILED", False
        outcome = await self._restore_network_live(previous)
        self._set_local_egress(previous)
        self._persist_network()
        return outcome or "XR_SOCKS5_SAVE_FAILED", False

    async def _recover_from_direct(self, previous: FtConfig, error: str) -> str:
        outcome = await self._restore_network_live(previous)
        if outcome == "XR_SOCKS5_ROLLBACK_FAILED":
            return outcome
        self._set_local_egress(previous)
        restored = self._persist_network()
        return (outcome or error) if restored else "XR_SOCKS5_ROLLBACK_STATE_FAILED"

    async def _restore_network_live(self, previous: FtConfig) -> str:
        try:
            self.state.egress_status = await self._apply_network_live(previous)
            return ""
        except Exception:
            log.error("FreeTurn network route rollback failed")
        if previous.egress == "proxy":
            try:
                await self.control.block_egress()
                self.state.egress_status = {"mode": "blocked", "ready": False}
                return "FT_NETWORK_ROLLBACK_BLOCKED"
            except Exception:
                self.state.egress_status = {"mode": "mismatch", "ready": False}
                log.error("FreeTurn emergency network block failed")
        return "XR_SOCKS5_ROLLBACK_FAILED"

    async def apply_network_health_mode(self, mode: str, *, fallback_enabled: bool | None = None, automatic: bool = True) -> bool:
        if mode not in {"proxy", "direct", "off"} or self.state.config.egress != "proxy" or not self.state.config.socks5.enabled:
            return False
        previous = copy.deepcopy(self.state.config)
        previous_status = copy.deepcopy(self.state.egress_status)
        candidate = copy.deepcopy(previous)
        if fallback_enabled is not None:
            if type(fallback_enabled) is not bool:
                return False
            candidate.socks5.fallback_enabled = fallback_enabled
        candidate.socks5.active_mode = mode
        if mode == "direct" and (candidate.socks5.fallback_enabled is not True or automatic and previous.effective_egress == "direct"):
            return False
        if not self.state.installed:
            self._set_local_egress(candidate)
            if self._persist_network():
                return True
            self._set_local_egress(previous, previous_status)
            return False
        disable_direct = previous.effective_egress == "direct" and not candidate.socks5.fallback_enabled
        policy_persisted = False
        if disable_direct:
            self._set_local_egress(candidate)
            policy_persisted = self._persist_network()
            if not policy_persisted:
                return await self._block_direct_fallback(candidate)
        try:
            plan = await self.network_config()
            if automatic and not self.state.running:
                return False
            plan.egress = "proxy"
            plan.socks5 = candidate.socks5
            candidate = plan
            candidate.check_egress()
            if disable_direct and self.state.egress_status.get("mode") == "blocked" and self.state.egress_status.get("ready") is False:
                self._set_local_egress(candidate, self.state.egress_status)
                return self._persist_network() or policy_persisted
        except Exception as exc:
            log.warning("FreeTurn health plan validation failed: %s", type(exc).__name__)
            if disable_direct and await self._block_direct_fallback(candidate, policy_persisted=policy_persisted):
                return True
            return False
        if mode == "direct":
            self._set_local_egress(candidate)
            if not self._persist_network():
                self._set_local_egress(previous, previous_status)
                return False
        try:
            status = await self._apply_network_live(candidate)
        except Exception as exc:
            log.warning("FreeTurn health transition failed: %s", type(exc).__name__)
            if disable_direct:
                return await self._block_direct_fallback(candidate, policy_persisted=policy_persisted)
            await self._restore_network_live(previous)
            self._set_local_egress(previous)
            self._persist_network()
            return False
        self._set_local_egress(candidate, status)
        if self._persist_network() or policy_persisted:
            return True
        await self._restore_network_live(previous)
        self._set_local_egress(previous)
        self._persist_network()
        return False

    async def _block_direct_fallback(self, candidate: FtConfig, *, policy_persisted: bool = False) -> bool:
        try:
            await self.control.block_egress()
        except Exception as exc:
            log.warning("FreeTurn fallback quarantine failed: %s", type(exc).__name__)
            return False
        self._set_local_egress(candidate, {"mode": "blocked", "ready": False})
        return self._persist_network() or policy_persisted

    async def set_network_fallback(self, enabled: bool) -> bool:
        if type(enabled) is not bool or not self.state.config.socks5.enabled:
            return False
        previous = copy.deepcopy(self.state.config)
        candidate = copy.deepcopy(previous)
        if candidate.socks5.fallback_enabled is enabled:
            return enabled or not self.state.installed or await self._verify_fallback_disabled()
        if not enabled and candidate.effective_egress == "direct":
            return await self.apply_network_health_mode("off", fallback_enabled=False, automatic=False)
        candidate.socks5.fallback_enabled = enabled
        self._set_local_egress(candidate)
        if self._persist_network():
            return enabled or not self.state.installed or await self._verify_fallback_disabled()
        self._set_local_egress(previous)
        return False

    async def _verify_fallback_disabled(self) -> bool:
        try:
            await self.network_config()
        except FtError:
            pass
        status = self.state.egress_status
        return (status.get("mode") == "blocked" and status.get("ready") is False
                or verified_proxy_endpoint(status, self.state.config.socks5))
