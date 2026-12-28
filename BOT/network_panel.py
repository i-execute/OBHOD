from __future__ import annotations

import asyncio
import copy
import logging
from dataclasses import replace
from os import geteuid
import time
from typing import Any

from . import inline, network_input, network_reconcile, xscreens
from .socks5 import Socks5Config, Socks5Error
from .store import StoreError
from .xray import XrayError, XrayInbound, inbound_daemon_config
from .xrayrpc import XrayControl, XrayError as RpcError, endpoint_proof_fields

log = logging.getLogger("obhod.panel.network")


class XrayNetworkMixin:
    def socks5_context(self, inbound_id: int) -> str:
        edit = self.socks5_edits.get(inbound_id, "")
        return f"{inbound_id}:socks5:{edit}" if edit else ""

    def clear_socks5_draft(self, inbound_id: int) -> None:
        context = self.socks5_context(inbound_id)
        if context:
            inline.revoke_context(context)
        self.socks5_edits.pop(inbound_id, None)
        self.socks5_deadlines.pop(inbound_id, None)
        self.socks5_drafts.pop(inbound_id, None)

    def _expire_socks5_draft(self, inbound_id: int, edit: str) -> None:
        if self.socks5_edits.get(inbound_id) == edit and inbound_id not in self.socks5_pending:
            self.clear_socks5_draft(inbound_id)

    def socks5_draft(self, inbound: XrayInbound, *, create: bool = False) -> Socks5Config:
        current = self.socks5_drafts.get(inbound.id)
        if current is None:
            current = copy.deepcopy(inbound.socks5)
            if create:
                self.socks5_drafts[inbound.id] = current
        if create and inbound.id not in self.socks5_edits:
            edit = network_input.new_edit_id()
            self.socks5_edits[inbound.id] = edit
            self.socks5_deadlines[inbound.id] = time.monotonic() + network_input.EDIT_TTL
            try:
                asyncio.get_running_loop().call_later(network_input.EDIT_TTL, self._expire_socks5_draft, inbound.id, edit)
            except RuntimeError:
                pass
        return current

    def active_socks5_input(self, ctx: str) -> XrayInbound | None:
        parts = str(ctx or "").split(":")
        if len(parts) != 3 or not parts[0].isdigit() or parts[1] != "socks5":
            return None
        inbound = self.state.inbound(parts[0])
        if inbound is None or self.socks5_context(inbound.id) != ctx or inbound.id not in self.socks5_drafts:
            return None
        if self.socks5_deadlines.get(inbound.id, 0) <= time.monotonic():
            self._expire_socks5_draft(inbound.id, self.socks5_edits[inbound.id])
            return None
        return inbound

    def socks5_screen(self, inbound: XrayInbound, *, error: str = "", notice: str = "", auth: bool = False) -> Any:
        return xscreens.socks5_settings_screen(
            self.view(notice=notice, error=error), inbound, self.socks5_draft(inbound, create=True),
            auth=auth, context=self.socks5_context(inbound.id),
        )

    async def socks5_action(self, chat_id: int, msg_id: int, ident: str, action: str = "", edit: str = "") -> None:
        from .panel import PanelError

        try:
            inbound = self.get(ident)
        except PanelError:
            await self.render(chat_id, msg_id, xscreens.home(self.view(error=self.tr()("XR_HOME_NOTICE_UNKNOWN"))))
            return
        if inbound.id in self.socks5_pending:
            await self.render(chat_id, msg_id, xscreens.busy_screen(self.tr()("XR_SOCKS5_TESTING"), self.bot.state.language))
            return
        if action in {"", "open"}:
            self.clear_socks5_draft(inbound.id)
            await self.render(chat_id, msg_id, xscreens.network_screen(self.view(), inbound))
            return
        if action == "socks5" and not edit:
            self.clear_socks5_draft(inbound.id)
            draft = self.socks5_draft(inbound, create=True)
            draft.enabled = True
            await self.render(chat_id, msg_id, self.socks5_screen(inbound))
            return
        if action in {"fallback-on", "fallback-off"} and not edit:
            if not inbound.socks5.enabled:
                await self.render(chat_id, msg_id, xscreens.network_screen(self.view(error=self.tr()("XR_SOCKS5_STALE")), inbound))
                return
            self.clear_socks5_draft(inbound.id)
            self.socks5_pending.add(inbound.id)
            try:
                await self.render(chat_id, msg_id, xscreens.busy_screen(self.tr()("XR_SOCKS5_TESTING"), self.bot.state.language))
                prior_policy = inbound.socks5.fallback_enabled
                updated = await network_input.finish_transaction(self.set_network_fallback(inbound, action == "fallback-on"))
                if updated or inbound.socks5.fallback_enabled is not prior_policy:
                    await self._refresh_subscription_after_network(inbound.id, preserve_current=updated)
                await self.render(chat_id, msg_id, xscreens.network_screen(self.view(
                    notice=self.tr()("XR_SOCKS5_FALLBACK_SAVED") if updated else "", error="" if updated else self.tr()("XR_SOCKS5_CONFIG_FAILED"),
                ), inbound))
            finally:
                self.socks5_pending.discard(inbound.id)
            return
        if action == "direct":
            self.clear_socks5_draft(inbound.id)
            if not inbound.socks5.enabled and self.network_route_status.get(inbound.id) != "mismatch":
                await self.render(chat_id, msg_id, xscreens.network_screen(self.view(), inbound))
                return
            candidate = copy.deepcopy(inbound.socks5)
            candidate.enabled = False
            candidate.active_mode = ""
            await self.commit_socks5_config(chat_id, msg_id, inbound, candidate)
            return
        if not edit or self.socks5_edits.get(inbound.id) != edit or self.active_socks5_input(self.socks5_context(inbound.id)) is None:
            await self.render(chat_id, msg_id, xscreens.network_screen(self.view(error=self.tr()("XR_SOCKS5_STALE")), inbound))
            return
        if action == "cancel":
            self.clear_socks5_draft(inbound.id)
            await self.render(chat_id, msg_id, xscreens.network_screen(self.view(), inbound))
        elif action in {"socks5", "auth"}:
            await self.render(chat_id, msg_id, self.socks5_screen(inbound, auth=action == "auth"))
        elif action == "clear-auth":
            draft = self.socks5_drafts[inbound.id]
            draft.username = ""
            draft.password = ""
            draft.udp_supported = None
            await self.render(chat_id, msg_id, self.socks5_screen(inbound, notice=self.tr()("XR_SOCKS5_AUTH_CLEARED")))
        elif action in {"fallback-on", "fallback-off"}:
            draft = self.socks5_drafts[inbound.id]
            draft.fallback_enabled = action == "fallback-on"
            draft.active_mode = ""
            await self.render(chat_id, msg_id, self.socks5_screen(inbound, notice=self.tr()("XR_SOCKS5_DRAFT_UPDATED")))
        elif action == "save":
            candidate = copy.deepcopy(self.socks5_drafts[inbound.id])
            candidate.enabled = True
            candidate.active_mode = ""
            await self.commit_socks5_config(chat_id, msg_id, inbound, candidate)
        else:
            await self.render(chat_id, msg_id, xscreens.network_screen(self.view(error=self.tr()("XR_HOME_NOTICE_UNKNOWN")), inbound))

    async def apply_socks5_input(self, chat_id: int, ident: str, ctx: str, value: str) -> None:
        inbound = self.active_socks5_input(ctx)
        if inbound is None:
            await self.send(chat_id, xscreens.home(self.view(error=self.tr()("XR_SOCKS5_STALE"))))
            return
        if inbound.id in self.socks5_pending:
            await self.send(chat_id, xscreens.busy_screen(self.tr()("XR_SOCKS5_TESTING"), self.bot.state.language))
            return
        auth = ident.endswith(("_username", "_pass"))
        if not value:
            await self.send(chat_id, self.socks5_screen(inbound, auth=auth))
            return
        try:
            updated = network_input.settings_input(self.socks5_drafts[inbound.id], ident, value)
        except (Socks5Error, UnicodeError, ValueError, TypeError):
            await self.send(chat_id, self.socks5_screen(inbound, error=self.tr()("XR_SOCKS5_AUTH_INVALID" if auth else "XR_SOCKS5_INVALID_SETTINGS"), auth=auth))
            return
        self.socks5_drafts[inbound.id] = updated
        await self.send(chat_id, self.socks5_screen(inbound, notice=self.tr()("XR_SOCKS5_DRAFT_UPDATED"), auth=auth))

    async def commit_socks5_config(self, chat_id: int, msg_id: int, inbound: XrayInbound, candidate: Socks5Config) -> None:
        t = self.tr()
        if inbound.id in self.socks5_pending:
            return
        candidate = copy.deepcopy(candidate)
        if inbound.enable and inbound.dirty:
            await self.render(chat_id, msg_id, xscreens.network_screen(self.view(error=t("XR_SOCKS5_DIRTY")), inbound))
            return
        self.socks5_pending.add(inbound.id)
        try:
            await self.render(chat_id, msg_id, xscreens.busy_screen(t("XR_SOCKS5_TESTING"), self.bot.state.language))
            error = await network_input.finish_transaction(self._commit_socks5_config(inbound, candidate))
            if error:
                rich = self.socks5_screen(inbound, error=t(error)) if candidate.enabled else xscreens.network_screen(self.view(error=t(error)), inbound)
                await self.render(chat_id, msg_id, rich)
                return
            self.clear_socks5_draft(inbound.id)
            self.network_route_status.pop(inbound.id, None)
            await self._refresh_subscription_after_network(inbound.id)
            notice = t("XR_SOCKS5_CONNECTED" if candidate.enabled else "XR_SOCKS5_DIRECT_SAVED")
            await self.render(chat_id, msg_id, xscreens.network_screen(self.view(notice=notice), inbound))
        finally:
            self.socks5_pending.discard(inbound.id)
            if self.socks5_deadlines.get(inbound.id, 1e99) <= time.monotonic():
                self._expire_socks5_draft(inbound.id, self.socks5_edits.get(inbound.id, ""))

    def _persist_socks5(self, inbound: XrayInbound, config: Socks5Config) -> bool:
        inbound.socks5 = copy.deepcopy(config)
        try:
            self.save()
            return True
        except (StoreError, OSError):
            log.warning("network state could not be persisted")
            return False

    def invalidate_stale_network_evidence(self, scope: list[XrayInbound] | None = None) -> None:
        selected = self.state.inbounds if scope is None else scope
        for item in selected:
            if not item.enable or not item.socks5.enabled:
                continue
            snapshot = self.state.subscription_route_health(item)
            status = self.network_route_status.get(item.id)
            expected = None
            if status == "verified" and item.socks5.effective_mode == "proxy":
                expected = "proxy"
            elif status == "fallback" and item.socks5.effective_mode == "direct" and item.socks5.fallback_enabled is True:
                expected = "direct"
            elif status == "blocked":
                expected = "off"
            if snapshot is None or snapshot.mode == expected:
                continue
            if self.state.invalidate_subscription_route(item.id):
                runtime = getattr(self.bot, "proxy_health_runtime", None)
                if runtime is not None and getattr(self.bot, "xray", None) is self:
                    runtime.pending_sync = True

    def _network_proof_scope(self) -> dict[int, tuple[Any, ...]] | None:
        if isinstance(self.control, XrayControl):
            return self.control.proof_scope(self.core.get("egress"))
        return None

    def _proxy_evidence_current(self, inbound: XrayInbound) -> bool:
        if not isinstance(self.control, XrayControl):
            return True
        try:
            return self._network_proof_scope().get(inbound.id) == endpoint_proof_fields(inbound)
        except (ValueError, TypeError, UnicodeError, AttributeError):
            return False

    async def _probe_network_core(self, replacement: XrayInbound | None = None) -> Any:
        if not isinstance(self.control, XrayControl):
            return await self.control.probe(self.bot.state.ssh)
        expected = [replacement if replacement is not None and item.id == replacement.id else item for item in self.state.inbounds]
        if replacement is not None and not any(item.id == replacement.id for item in expected):
            expected.append(replacement)
        return await self.control.probe(self.bot.state.ssh, expected=expected)

    async def reconcile_network_startup(self, *, scope: list[XrayInbound] | None = None, persist: bool = True) -> bool:
        from .panel import state_report

        selected = self.state.inbounds if scope is None else scope
        def update(statuses: dict[int, str]) -> None:
            if scope is None:
                self.network_route_status = statuses
            else:
                for item in selected:
                    self.network_route_status.pop(item.id, None)
                self.network_route_status.update(statuses)
        update({item.id: "unverified" for item in selected if item.socks5.enabled})
        self.network_status_core = self.core
        if isinstance(self.control, XrayControl) and geteuid() != 0:
            self.invalidate_stale_network_evidence(selected)
            return False
        try:
            self.core = state_report(await self._probe_network_core())
        except Exception as exc:
            log.warning("Xray route evidence unavailable: %s", type(exc).__name__)
            self.invalidate_stale_network_evidence(selected)
            return False
        statuses, stop_daemons, stop_legacy = network_reconcile.reconciliation(selected, self.core.get("egress"), self.core if isinstance(self.control, XrayControl) else {}, self._network_proof_scope())
        update(statuses)
        for ident in sorted(stop_daemons):
            try:
                self.core = state_report(await network_input.finish_transaction(self.control.inbound_stop(self.bot.state.ssh, ident)))
            except Exception as exc:
                log.error("Xray could not quarantine inbound %s (%s)", ident, type(exc).__name__)
        if stop_legacy:
            try:
                self.core = state_report(await network_input.finish_transaction(self.control.stop(self.bot.state.ssh, disable=True)))
            except Exception as exc:
                log.error("Xray could not quarantine the shared runtime (%s)", type(exc).__name__)
        if stop_daemons or stop_legacy:
            try:
                self.core = state_report(await self._probe_network_core())
            except Exception as exc:
                log.warning("Xray quarantine could not be verified (%s)", type(exc).__name__)
            else:
                statuses, _, _ = network_reconcile.reconciliation(selected, self.core.get("egress"), self.core if isinstance(self.control, XrayControl) else {}, self._network_proof_scope())
                update(statuses)
        self.network_status_core = self.core
        self.invalidate_stale_network_evidence(selected)
        self.bot.state.last_probe = dict(self.core)
        if persist:
            try:
                self.save()
            except (StoreError, OSError):
                log.warning("Xray route evidence could not be persisted")
        return True

    async def require_protected_route_safe(self, scope: list[XrayInbound] | None = None, *, raw_restart: bool = False) -> None:
        from .panel import PanelError

        if not isinstance(self.control, XrayControl):
            return
        protected = [item for item in (self.state.inbounds if scope is None else scope) if item.socks5.enabled]
        if not protected:
            return
        if not await self.reconcile_network_startup(scope=protected, persist=False):
            raise PanelError(self.tr()("XR_NETWORK_RUNTIME_UNKNOWN"))
        if raw_restart and self.core.get("daemons"):
            raise PanelError(self.tr()("XR_MONOLITH_MISMATCH"))
        for item in protected:
            status = self.network_route_status.get(item.id, "unverified")
            if status not in {"verified", "fallback", "blocked"} or raw_restart and status not in {"verified", "fallback"}:
                raise PanelError(self.tr()("XR_NETWORK_RUNTIME_MISMATCH"))

    def refresh_network_status_view(self) -> None:
        if self.network_status_core is self.core:
            stale = [item for item in self.state.inbounds if self.network_route_status.get(item.id) == "verified" and not self._proxy_evidence_current(item)]
            if stale:
                for item in stale:
                    self.network_route_status[item.id] = "unverified"
                self.invalidate_stale_network_evidence(stale)
            return
        self.network_status_core = self.core
        if self.core.get("egress") or isinstance(self.control, XrayControl):
            self.network_route_status, _, _ = network_reconcile.reconciliation(
                self.state.inbounds, self.core.get("egress"), self.core if isinstance(self.control, XrayControl) else {}, self._network_proof_scope(),
            )
            self.invalidate_stale_network_evidence()

    async def _refresh_network_mode(self) -> None:
        from .panel import state_report

        if isinstance(self.control, XrayControl):
            self.core = state_report(await self._probe_network_core())
            self.bot.state.last_probe = dict(self.core)

    def _uses_inbound_daemons(self) -> bool:
        return callable(getattr(self.control, "inbound_apply", None)) and (
            not isinstance(self.control, XrayControl) or bool(self.core.get("daemons")) or not bool(self.core.get("config_exists"))
        )

    def _legacy_monolith(self) -> bool:
        return not self._uses_inbound_daemons() and callable(getattr(self.control, "apply", None))

    def _other_dirty_inbounds(self, inbound: XrayInbound) -> bool:
        return any(item.id != inbound.id and item.enable and item.dirty for item in self.state.inbounds)

    def _assert_monolith_ownership(self, inbound: XrayInbound, *, allow_target_change: bool = False) -> None:
        from .panel import PanelError

        if not isinstance(self.control, XrayControl) or not self._legacy_monolith():
            return
        remembered = str(self.state.last_core.get("config_digest", "") or "")
        observed = str(self.core.get("config_digest", "") or "")
        if remembered and observed and remembered != observed:
            raise PanelError(self.tr()("XR_MONOLITH_MISMATCH"))
        expected = {item.port for item in self.state.inbounds if item.enable}
        if self.state.api_enabled:
            expected.add(self.state.api_port)
        actual = set(self.core.get("ports", []))
        if actual == expected:
            return
        if allow_target_change and remembered and remembered == observed and inbound.enable:
            stable = {item.port for item in self.state.inbounds if item.enable and item.id != inbound.id}
            if self.state.api_enabled:
                stable.add(self.state.api_port)
            if stable <= actual and len(actual - stable) == 1:
                return
        raise PanelError(self.tr()("XR_MONOLITH_MISMATCH"))

    def _invalidate_monolith_digest(self) -> None:
        if isinstance(self.control, XrayControl) and self._legacy_monolith():
            self.core["config_digest"] = ""

    async def _commit_socks5_config(self, inbound: XrayInbound, candidate: Socks5Config) -> str:
        from .panel import PanelError

        previous = copy.deepcopy(inbound.socks5)
        live = bool(inbound.enable)
        try:
            candidate.validate()
            if candidate.enabled:
                await self._socks5_probe(candidate, timeout=5.0)
        except Socks5Error as exc:
            return "XR_SOCKS5_TEST_FAILED" if exc.code in {"unreachable", "reply"} else "XR_SOCKS5_INVALID_SETTINGS"
        except (UnicodeError, ValueError, TypeError):
            return "XR_SOCKS5_INVALID_SETTINGS"
        try:
            await self._refresh_network_mode()
            if live and isinstance(self.control, XrayControl) and not self.core.get("config_exists"):
                return "XR_SOCKS5_CONFIG_FAILED"
            if live and self._legacy_monolith() and self._other_dirty_inbounds(inbound):
                return "XR_MONOLITH_DIRTY"
            if live:
                try:
                    self._assert_monolith_ownership(inbound)
                except PanelError:
                    return "XR_MONOLITH_MISMATCH"
                targets = self.state.inbounds if self._legacy_monolith() else [inbound]
                targets = [item for item in targets if candidate.enabled or item.id != inbound.id]
                try:
                    await self.require_protected_route_safe(targets)
                except PanelError:
                    return "XR_NETWORK_RUNTIME_MISMATCH"
            if not live or not candidate.enabled:
                await self.test_socks5_candidate_config(inbound, candidate)
        except (RpcError, XrayError, PanelError, OSError, ValueError, TypeError, StoreError):
            return "XR_SOCKS5_CONFIG_FAILED"
        if not live:
            if self._persist_socks5(inbound, candidate):
                return ""
            self._persist_socks5(inbound, previous)
            return "XR_SOCKS5_SAVE_FAILED"
        if not candidate.enabled:
            self._invalidate_monolith_digest()
            if not self._persist_socks5(inbound, candidate):
                self._persist_socks5(inbound, previous)
                return "XR_SOCKS5_SAVE_FAILED"
            try:
                await self.apply_socks5_candidate_live(inbound, candidate)
            except (RpcError, XrayError, PanelError, OSError, ValueError, TypeError, StoreError):
                return await self._recover_from_direct(inbound, previous, "XR_SOCKS5_CONFIG_FAILED")
            try:
                self.save()
            except (StoreError, OSError):
                return await self._recover_from_direct(inbound, previous, "XR_SOCKS5_SAVE_FAILED")
            return ""
        try:
            await self.apply_socks5_candidate_live(inbound, candidate)
        except (RpcError, XrayError, PanelError, OSError, ValueError, TypeError, StoreError):
            outcome = await self._restore_socks5_live(inbound, previous)
            return outcome or "XR_SOCKS5_CONFIG_FAILED"
        if self._persist_socks5(inbound, candidate):
            return ""
        if not previous.enabled:
            self._invalidate_monolith_digest()
            if not self._persist_socks5(inbound, previous):
                inbound.socks5 = copy.deepcopy(candidate)
                return "XR_SOCKS5_SAVE_FAILED"
            outcome = await self._restore_socks5_live(inbound, previous)
            if not outcome:
                self._persist_socks5(inbound, previous)
            return outcome or "XR_SOCKS5_SAVE_FAILED"
        outcome = await self._restore_socks5_live(inbound, previous)
        self._persist_socks5(inbound, previous)
        return outcome or "XR_SOCKS5_SAVE_FAILED"

    async def _recover_from_direct(self, inbound: XrayInbound, previous: Socks5Config, error: str) -> str:
        outcome = await self._restore_socks5_live(inbound, previous)
        if outcome == "XR_SOCKS5_ROLLBACK_FAILED":
            return outcome
        restored = self._persist_socks5(inbound, previous)
        return (outcome or error) if restored else "XR_SOCKS5_ROLLBACK_STATE_FAILED"

    async def _restore_socks5_live(self, inbound: XrayInbound, previous: Socks5Config) -> str:
        from .panel import state_report

        try:
            await self.apply_socks5_candidate_live(inbound, previous, preflight=False)
            return ""
        except Exception:
            log.error("network route rollback failed for inbound %s", inbound.id)
        if not previous.enabled:
            return "XR_SOCKS5_ROLLBACK_FAILED"
        daemon_mode = self._uses_inbound_daemons()
        stop = getattr(self.control, "inbound_stop" if daemon_mode else "stop", None)
        if callable(stop):
            try:
                stopped = await stop(self.bot.state.ssh, inbound.id) if daemon_mode else await stop(self.bot.state.ssh, disable=True)
                self.core = state_report(stopped)
                self.bot.state.last_probe = dict(self.core)
                service = self.core.get("daemons", {}).get(str(inbound.id), "") if daemon_mode else self.core.get("service", "")
                if service in {"inactive", "failed", "absent", "stopped", "dead"} and inbound.port not in self.core.get("listening", []):
                    return "XR_SOCKS5_ROLLBACK_STOPPED" if daemon_mode else "XR_SOCKS5_ROLLBACK_CORE_STOPPED"
            except Exception:
                log.error("network route emergency stop failed for inbound %s", inbound.id)
        return "XR_SOCKS5_ROLLBACK_FAILED"

    async def test_socks5_candidate_config(self, inbound: XrayInbound, candidate: Socks5Config) -> None:
        from .panel import PanelError

        test = getattr(self.control, "test_config", None)
        installed = bool(self.core.get("installed"))
        if not callable(test) or (not inbound.enable and not installed):
            if candidate.enabled or inbound.enable:
                raise PanelError(self.tr()("XR_SOCKS5_CONFIG_FAILED"))
            return
        probe_inbound = copy.deepcopy(inbound)
        probe_inbound.socks5 = candidate
        text = self._socks5_daemon_config(probe_inbound) if not inbound.enable or self._uses_inbound_daemons() else self._monolith_config(probe_inbound)
        valid, _output = await test(self.bot.state.ssh, text)
        if not valid:
            raise PanelError(self.tr()("XR_SOCKS5_CONFIG_FAILED"))

    def _monolith_config(self, replacement: XrayInbound | None, *, remove_id: int = 0) -> str:
        staged = copy.deepcopy(self.state)
        if remove_id:
            staged.inbounds = [item for item in staged.inbounds if item.id != remove_id]
        if replacement is not None:
            staged.inbounds = [replacement if item.id == replacement.id else item for item in staged.inbounds]
        return staged.to_config()

    def _socks5_daemon_config(self, inbound: XrayInbound) -> str:
        return inbound_daemon_config(
            inbound,
            log_level=self.state.log_level,
            dns_servers=list(self.state.dns_servers or []),
            mask_address=self.state.effective_mask_address(),
            access_log=self.state.effective_access_log(),
        )

    async def apply_socks5_candidate_live(self, inbound: XrayInbound, candidate: Socks5Config, *, preflight: bool = True) -> None:
        from .panel import PanelError, state_report

        probe_inbound = copy.deepcopy(inbound)
        probe_inbound.socks5 = candidate
        if preflight and probe_inbound.security == "reality":
            _result, target_error = await self.probe_reality_inbound(probe_inbound)
            if target_error:
                raise PanelError(self.tr()("XR_SOCKS5_CONFIG_FAILED"))
        if self._uses_inbound_daemons():
            result = await self.control.inbound_apply(
                self.bot.state.ssh, probe_inbound.id, self._socks5_daemon_config(probe_inbound),
                remark=probe_inbound.remark, version=self.state.install_version(),
            )
        elif self._legacy_monolith():
            result = await self.control.apply(self.bot.state.ssh, self._monolith_config(probe_inbound), version=self.state.install_version())
        else:
            raise PanelError(self.tr()("XR_SOCKS5_CONFIG_FAILED"))
        self.core = state_report(result)
        if isinstance(self.control, XrayControl):
            self.core = state_report(await self._probe_network_core(probe_inbound))
            if candidate.enabled and not self._mode_verified(inbound, candidate):
                raise PanelError(self.tr()("XR_NETWORK_RUNTIME_MISMATCH"))
        self.bot.state.last_probe = dict(self.core)

    async def _refresh_subscription_after_network(self, inbound_id: int, *, preserve_current: bool = False) -> None:
        invalidate = getattr(self.state, "invalidate_subscription_route", None)
        inbound = self.state.inbound(inbound_id)
        cached = getattr(self.state, "subscription_routes", {}).get(str(inbound_id))
        revision = getattr(self.state, "subscription_route_revision", None)
        current = preserve_current and inbound is not None and callable(revision) and cached is not None and cached[0] == revision(inbound)
        if callable(invalidate) and not current:
            invalidate(inbound_id)
        try:
            await self.bot.subs_sync()
        except Exception as exc:
            log.warning("subscription refresh after network change failed: %s", type(exc).__name__)

    def _mode_verified(self, inbound: XrayInbound, candidate: Socks5Config) -> bool:
        expected = {"proxy": "verified", "off": "blocked", "direct": "fallback"}[candidate.effective_mode]
        if not isinstance(self.control, XrayControl):
            self.network_route_status[inbound.id] = expected
            return True
        staged = copy.deepcopy(inbound)
        staged.socks5 = candidate
        statuses, stop_daemons, stop_legacy = network_reconcile.reconciliation([staged], self.core.get("egress"), self.core, self._network_proof_scope())
        if stop_daemons or stop_legacy or statuses.get(inbound.id) != expected:
            return False
        self.network_route_status[inbound.id] = expected
        return True

    async def _quarantine_one(self, inbound: XrayInbound) -> bool:
        from .panel import state_report

        try:
            if self._uses_inbound_daemons():
                stopped = await self.control.inbound_stop(self.bot.state.ssh, inbound.id)
                self.core = state_report(stopped)
                service = self.core.get("daemons", {}).get(str(inbound.id), "")
            elif self._legacy_monolith() and not any(item.id != inbound.id and item.enable for item in self.state.inbounds):
                self.core = state_report(await self.control.stop(self.bot.state.ssh, disable=True))
                service = self.core.get("service", "")
            else:
                return False
            self.bot.state.last_probe = dict(self.core)
            if service in {"inactive", "failed", "absent", "stopped", "dead"} and inbound.port not in self.core.get("listening", []):
                self.network_route_status[inbound.id] = "blocked"
                return True
        except Exception as exc:
            log.warning("inbound quarantine failed: %s", type(exc).__name__)
        return False

    async def apply_network_health_mode(self, inbound: XrayInbound, mode: str, *, fallback_enabled: bool | None = None, automatic: bool = True) -> bool:
        from .panel import PanelError

        if not inbound.socks5.enabled or mode not in {"proxy", "direct", "off"}:
            return False
        previous = copy.deepcopy(inbound.socks5)
        candidate = copy.deepcopy(previous)
        if fallback_enabled is not None:
            if type(fallback_enabled) is not bool:
                return False
            candidate.fallback_enabled = fallback_enabled
        candidate.active_mode = mode
        if mode == "direct" and (candidate.fallback_enabled is not True or automatic and previous.effective_mode == "direct"):
            return False
        if not inbound.enable:
            if self._persist_socks5(inbound, candidate):
                return True
            inbound.socks5 = previous
            return False
        disable_direct = previous.effective_mode == "direct" and candidate.fallback_enabled is False
        if automatic and inbound.dirty:
            return False
        policy_persisted = False
        if disable_direct:
            policy_persisted = self._persist_socks5(inbound, candidate)
            if not policy_persisted:
                try:
                    await self._refresh_network_mode()
                except Exception as exc:
                    log.warning("inbound fallback state refresh failed: %s", type(exc).__name__)
                if await self._quarantine_one(inbound):
                    return self._persist_socks5(inbound, candidate)
                return False
        try:
            candidate.validate()
            await self._refresh_network_mode()
            if automatic and isinstance(self.control, XrayControl):
                daemon_status = self.core.get("daemons", {}).get(str(inbound.id))
                if self._uses_inbound_daemons():
                    if daemon_status != "active":
                        return False
                elif self.core.get("service") != "active":
                    return False
            if self._legacy_monolith():
                if self._other_dirty_inbounds(inbound) or automatic and any(item.id != inbound.id and item.enable for item in self.state.inbounds):
                    raise PanelError(self.tr()("XR_MONOLITH_MISMATCH"))
                self._assert_monolith_ownership(inbound)
            if inbound.dirty:
                if disable_direct and await self._quarantine_one(inbound):
                    self._persist_socks5(inbound, candidate)
                    return policy_persisted
                return False
            if mode == "direct":
                await self.require_protected_route_safe(self.state.inbounds if self._legacy_monolith() else [inbound])
            await self.test_socks5_candidate_config(inbound, candidate)
        except (RpcError, XrayError, PanelError, OSError, ValueError, TypeError, StoreError):
            if disable_direct and await self._quarantine_one(inbound):
                self._persist_socks5(inbound, candidate)
                return policy_persisted
            return False
        if mode == "direct":
            if not self._persist_socks5(inbound, candidate):
                inbound.socks5 = previous
                return False
        try:
            await self.apply_socks5_candidate_live(inbound, candidate, preflight=False)
            if not self._mode_verified(inbound, candidate):
                raise PanelError(self.tr()("XR_NETWORK_RUNTIME_MISMATCH"))
        except Exception as exc:
            log.warning("inbound health transition failed: %s", type(exc).__name__)
            if disable_direct:
                if await self._quarantine_one(inbound):
                    self._persist_socks5(inbound, candidate)
                    return policy_persisted
                return False
            await self._restore_socks5_live(inbound, previous)
            self._persist_socks5(inbound, previous)
            return False
        if self._persist_socks5(inbound, candidate) or policy_persisted:
            return True
        await self._restore_socks5_live(inbound, previous)
        self._persist_socks5(inbound, previous)
        return False

    async def set_network_fallback(self, inbound: XrayInbound, enabled: bool) -> bool:
        if type(enabled) is not bool or not inbound.socks5.enabled:
            return False
        previous = copy.deepcopy(inbound.socks5)
        candidate = copy.deepcopy(previous)
        if not enabled and candidate.effective_mode == "direct":
            return await self.apply_network_health_mode(inbound, "off", fallback_enabled=False, automatic=False)
        changed = candidate.fallback_enabled is not enabled
        revision = getattr(self.state, "subscription_route_revision", None)
        cached = getattr(self.state, "subscription_routes", {}).get(str(inbound.id))
        old_revision = revision(inbound) if callable(revision) else ""
        candidate.fallback_enabled = enabled
        if changed and not self._persist_socks5(inbound, candidate):
            inbound.socks5 = previous
            return False
        if not enabled and inbound.enable and isinstance(self.control, XrayControl):
            try:
                await self.require_protected_route_safe([inbound])
            except Exception as exc:
                log.warning("fallback policy reconciliation failed: %s", type(exc).__name__)
                self.state.invalidate_subscription_route(inbound.id)
                return False
        if changed:
            self._rebind_fresh_proxy_label(inbound, enabled, cached, old_revision)
        return True

    def _rebind_fresh_proxy_label(self, inbound: XrayInbound, enabled: bool, cached: Any, old_revision: str) -> None:
        from .proxy_health import RouteHealth
        if (cached is None or cached[0] != old_revision or not isinstance(cached[1], RouteHealth)
                or inbound.socks5.effective_mode != "proxy" or self.network_route_status.get(inbound.id) != "verified" or not self._proxy_evidence_current(inbound)):
            return
        value = cached[1]
        if value.mode != "proxy" or value.status != "up" or value.egress is None or value.valid_until is None or value.valid_until <= time.monotonic():
            return
        revision = getattr(self.state, "subscription_route_revision", None)
        update = getattr(self.state, "update_subscription_route", None)
        if callable(revision) and callable(update):
            new_revision = revision(inbound)
            update(inbound.id, replace(value, fallback_enabled=enabled, revision=new_revision), expected_revision=new_revision)
