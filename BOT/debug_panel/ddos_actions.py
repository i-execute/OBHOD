from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time

from .. import antiddos, dscreens, guard, notify, rkn_live


class DdosActions:
    @staticmethod
    def _ddos_remove_ready(status: antiddos.Status) -> bool:
        digest = status.policy_sha256
        return bool(status.installed and status.enabled and status.table and status.table_inspection == "present"
                    and status.transaction_state == "none" and len(digest) == 64
                    and all(char in "0123456789abcdef" for char in digest))

    async def _ddos_action(self, chat_id: int, msg_id: int, action: str, cooldown: float) -> None:
        t = self.tr()
        self.ddos_busy = False
        key = (chat_id, msg_id)
        if action != "adopt_policy" and not action.startswith("adopt_do:"):
            self.ddos_adopt_confirm.pop(key, None)
        if action != "wal_recover" and not action.startswith("wal_do:"):
            self.ddos_wal_confirm.pop(key, None)
        if action != "reconcile" and not action.startswith("reconcile_do:"):
            self.ddos_reconcile_confirm.pop(key, None)
        if action != "remove" and not action.startswith("remove_do:"):
            self.ddos_remove_confirm.pop(key, None)
        if action == "remove":
            self.ddos_remove_confirm.pop(key, None)
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                current = await guard.ddos_call(client, getattr(self.bot.state, "ssh", None), ["status"], 60)
                local = antiddos.Policy.from_dict(self.bot.state.ddos)
                if not self._ddos_remove_ready(current) or antiddos.firewall_policy_differs(local, current.policy):
                    raise ValueError(t("DDOS_REMOVE_UNAVAILABLE"))
                now = time.monotonic()
                for pending, item in list(self.ddos_remove_confirm.items()):
                    if pending[0] == chat_id or item[2] < now:
                        self.ddos_remove_confirm.pop(pending, None)
                if len(self.ddos_remove_confirm) >= 64:
                    oldest = min(self.ddos_remove_confirm, key=lambda item: self.ddos_remove_confirm[item][2])
                    self.ddos_remove_confirm.pop(oldest, None)
                token = secrets.token_hex(8)
                self.ddos_remove_confirm[key] = (token, current.policy_sha256, now + 120.0)
                self.ddos = current
                self.error = ""
                await self.render(chat_id, msg_id, dscreens.ddos_remove_screen(self.view(), token))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action.startswith("remove_do:"):
            confirm = self.ddos_remove_confirm.pop(key, None)
            token = action.split(":", 1)[1]
            if not confirm or not secrets.compare_digest(token, confirm[0]) or time.monotonic() > confirm[2]:
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(error=t("DDOS_RECONCILE_STALE"))))
                return
            if not self.cooled("dd:remove", cooldown):
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DBG_LIMIT"))))
                return
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                cfg = getattr(self.bot.state, "ssh", None)
                current = await guard.ddos_call(client, cfg, ["status"], 60)
                local = antiddos.Policy.from_dict(self.bot.state.ddos)
                if not self._ddos_remove_ready(current) or current.policy_sha256 != confirm[1] or antiddos.firewall_policy_differs(local, current.policy):
                    raise ValueError(t("DDOS_RECONCILE_STALE"))
                self.ddos = await guard.ddos_call(client, cfg, ["remove", "--expected_policy_sha=" + confirm[1]], 300)
                if hasattr(self.bot, "ddos_state"):
                    self.bot.ddos_state = self.ddos
                if self.ddos.installed or self.ddos.enabled or self.ddos.table or self.ddos.table_inspection != "absent" or self.ddos.transaction_state != "none":
                    raise ValueError(t("DDOS_REMOVE_UNAVAILABLE"))
                previous = self.bot.state.ddos
                local.enabled = False
                self.bot.state.ddos = local.to_dict()
                try:
                    if hasattr(self.bot, "save"):
                        self.bot.save()
                except Exception:
                    self.bot.state.ddos = previous
                    raise
                self.error = ""
                self.note("dd", "remove", "ok")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DDOS_REMOVE_DONE"))))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                self.note("dd", "remove", "fail")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action == "adopt_policy":
            self.ddos_adopt_confirm.pop(key, None)
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                current = await guard.ddos_call(client, getattr(self.bot.state, "ssh", None), ["status"], 60)
                digest = current.policy_sha256
                if not current.installed or current.transaction_state != "none" or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                    raise ValueError(t("DDOS_ADOPT_UNAVAILABLE"))
                local = antiddos.Policy.from_dict(self.bot.state.ddos)
                if not antiddos.firewall_policy_differs(local, current.policy):
                    raise ValueError(t("DDOS_ADOPT_UNAVAILABLE"))
                local_sha = hashlib.sha256(json.dumps(local.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                now = time.monotonic()
                for pending, item in list(self.ddos_adopt_confirm.items()):
                    if pending[0] == chat_id or item[3] < now:
                        self.ddos_adopt_confirm.pop(pending, None)
                if len(self.ddos_adopt_confirm) >= 64:
                    oldest = min(self.ddos_adopt_confirm, key=lambda item: self.ddos_adopt_confirm[item][3])
                    self.ddos_adopt_confirm.pop(oldest, None)
                token = secrets.token_hex(8)
                self.ddos_adopt_confirm[key] = (token, digest, local_sha, now + 120.0)
                self.ddos = current
                self.error = ""
                await self.render(chat_id, msg_id, dscreens.ddos_adopt_screen(self.view(), current, token))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action.startswith("adopt_do:"):
            confirm = self.ddos_adopt_confirm.pop(key, None)
            token = action.split(":", 1)[1]
            if not confirm or not secrets.compare_digest(token, confirm[0]) or time.monotonic() > confirm[3]:
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(error=t("DDOS_RECONCILE_STALE"))))
                return
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                current = await guard.ddos_call(client, getattr(self.bot.state, "ssh", None), ["status"], 60)
                local = antiddos.Policy.from_dict(self.bot.state.ddos)
                local_sha = hashlib.sha256(json.dumps(local.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                if not current.installed or current.transaction_state != "none" or current.policy_sha256 != confirm[1] or local_sha != confirm[2]:
                    raise ValueError(t("DDOS_RECONCILE_STALE"))
                merged = current.policy.to_dict()
                merged["custom_sources"] = local.custom_sources
                merged["disabled_sources"] = local.disabled_sources
                previous = self.bot.state.ddos
                self.bot.state.ddos = antiddos.Policy.from_dict(merged).to_dict()
                try:
                    self.bot.save()
                except Exception:
                    self.bot.state.ddos = previous
                    raise
                self.ddos = current
                if hasattr(self.bot, "ddos_state"):
                    self.bot.ddos_state = current
                self.error = ""
                self.note("dd", "adopt_policy", "ok")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DDOS_ADOPT_DONE"))))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                self.note("dd", "adopt_policy", "fail")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action == "wal_recover":
            self.ddos_wal_confirm.pop(key, None)
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                current = await guard.ddos_call(client, getattr(self.bot.state, "ssh", None), ["status"], 60)
                digest = current.transaction_digest
                if current.transaction_state not in ("automatic", "manual") or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                    raise ValueError(t("DDOS_WAL_UNAVAILABLE"))
                now = time.monotonic()
                for pending, item in list(self.ddos_wal_confirm.items()):
                    if pending[0] == chat_id or item[2] < now:
                        self.ddos_wal_confirm.pop(pending, None)
                if len(self.ddos_wal_confirm) >= 64:
                    oldest = min(self.ddos_wal_confirm, key=lambda item: self.ddos_wal_confirm[item][2])
                    self.ddos_wal_confirm.pop(oldest, None)
                token = secrets.token_hex(8)
                self.ddos_wal_confirm[key] = (token, digest, now + 120.0)
                self.ddos = current
                self.error = ""
                await self.render(chat_id, msg_id, dscreens.ddos_wal_screen(self.view(), current, token))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action.startswith("wal_do:"):
            confirm = self.ddos_wal_confirm.pop(key, None)
            token = action.split(":", 1)[1]
            if not confirm or not secrets.compare_digest(token, confirm[0]) or time.monotonic() > confirm[2]:
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(error=t("DDOS_RECONCILE_STALE"))))
                return
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                await client._call(getattr(self.bot.state, "ssh", None), guard.DDOS_SCRIPT, "ddos script", ["recover-policy", "--expected_sha=" + confirm[1]], 180)
                self.error = ""
                await self.ddos_refresh(probe=False)
                if self.ddos is None or self.error:
                    raise ValueError(t("DDOS_WAL_STATUS_FAILED"))
                if hasattr(self.bot, "ddos_state"):
                    self.bot.ddos_state = self.ddos
                self.note("dd", "wal_recover", "ok")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DDOS_WAL_DONE"))))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                self.note("dd", "wal_recover", "fail")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action == "reconcile":
            self.ddos_reconcile_confirm.pop(key, None)
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                current = await guard.ddos_call(client, getattr(self.bot.state, "ssh", None), ["status"], 60)
                fingerprint = current.reconcile_fingerprint
                if len(fingerprint) != 64 or any(char not in "0123456789abcdef" for char in fingerprint):
                    raise ValueError(t("DDOS_RECONCILE_UNAVAILABLE"))
                now = time.monotonic()
                for pending, item in list(self.ddos_reconcile_confirm.items()):
                    if pending[0] == chat_id or item[2] < now:
                        self.ddos_reconcile_confirm.pop(pending, None)
                if len(self.ddos_reconcile_confirm) >= 64:
                    oldest = min(self.ddos_reconcile_confirm, key=lambda item: self.ddos_reconcile_confirm[item][2])
                    self.ddos_reconcile_confirm.pop(oldest, None)
                token = secrets.token_hex(8)
                self.ddos_reconcile_confirm[key] = (token, fingerprint, now + 120.0)
                self.ddos = current
                self.error = ""
                await self.render(chat_id, msg_id, dscreens.ddos_reconcile_screen(self.view(), current, token))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action.startswith("reconcile_do:"):
            confirm = self.ddos_reconcile_confirm.pop(key, None)
            token = action.split(":", 1)[1]
            if not confirm or not secrets.compare_digest(token, confirm[0]) or time.monotonic() > confirm[2]:
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(error=t("DDOS_RECONCILE_STALE"))))
                return
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                self.ddos = await guard.ddos_call(client, getattr(self.bot.state, "ssh", None), ["reconcile", "--expected_sha=" + confirm[1]], 180)
                if hasattr(self.bot, "ddos_state"):
                    self.bot.ddos_state = self.ddos
                self.error = ""
                self.note("dd", "reconcile", "ok")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DDOS_RECONCILE_DONE"))))
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                self.note("dd", "reconcile", "fail")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action in ("", "open", "refresh"):
            self.ddos_in_ips = False
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            await self.ddos_refresh(probe=action == "open")
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action in ("schedule", "sched12", "sched6", "schedoff"):
            client = guard.GuardClient(self.bot.control)
            cfg = getattr(self.bot.state, "ssh", None)
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                argv = ["schedule-status"] if action == "schedule" else ["schedule-set", "--mode=" + ("off" if action == "schedoff" else ("calendar" if action == "sched6" else "hours")), "--value=" + ("06:00" if action == "sched6" else "12")]
                self.record_rkn_schedule({})
                response = await client._call(cfg, guard.DDOS_SCRIPT, "ddos script", argv, 60)
                schedule = response.data
                self.record_rkn_schedule(schedule)
                self.error = ""
            except Exception as exc:
                self.record_rkn_schedule({})
                self.error = str(getattr(exc, "message", exc))[:160]
                schedule = {}
            await self.render(chat_id, msg_id, dscreens.ddos_schedule_screen(self.view(), schedule))
            return
        if action == "exceptions":
            await self.render(chat_id, msg_id, dscreens.ddos_exceptions_screen(self.view(), antiddos.Policy.from_dict(self.bot.state.ddos)))
            return
        if action == "src" or action.startswith("src:"):
            policy = antiddos.Policy.from_dict(self.bot.state.ddos)
            parts = action.split(":")
            page = 0
            if len(parts) == 3 and parts[1] == "p":
                try:
                    page = max(0, int(parts[2]))
                except ValueError:
                    page = 0
            elif len(parts) == 3 and parts[1] in ("t", "d"):
                entries = [url for _, url in antiddos.RKN_SOURCES] + policy.custom_sources
                matches = [url for url in entries if hashlib.sha256(url.encode("utf-8")).hexdigest()[:12] == parts[2]]
                if len(matches) != 1:
                    self.error = t("DDOS_SOURCE_STALE")
                else:
                    url = matches[0]
                    if parts[1] == "d":
                        if url not in policy.custom_sources:
                            self.error = t("DDOS_SOURCE_STALE")
                        elif url not in policy.disabled_sources and len([item for item in entries if item not in policy.disabled_sources]) <= 1:
                            self.error = t("DDOS_SOURCE_LAST")
                        else:
                            policy.custom_sources.remove(url)
                            policy.disabled_sources = [item for item in policy.disabled_sources if item != url]
                    elif url in policy.disabled_sources:
                        policy.disabled_sources.remove(url)
                    elif len([item for item in entries if item not in policy.disabled_sources]) <= 1:
                        self.error = t("DDOS_SOURCE_LAST")
                    else:
                        policy.disabled_sources.append(url)
                    if not self.error:
                        self.bot.state.ddos = policy.to_dict()
                        if hasattr(self.bot, "save"):
                            self.bot.save()
                        if self.ddos is not None and self.ddos.installed and policy.enabled and policy.rkn_enabled:
                            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
                            try:
                                await self.auto_sync_rkn()
                                if self.rkn_sync_errors:
                                    self.error = t("DDOS_RKN_PARTIAL", errors=len(self.rkn_sync_errors))
                            except Exception as exc:
                                self.error = str(getattr(exc, "message", exc))[:160]
            await self.render(chat_id, msg_id, dscreens.ddos_sources_screen(self.view(), policy, page, self.rkn_source_cache()))
            return
        if action == "log_toggle":
            policy = antiddos.Policy.from_dict(self.bot.state.ddos)
            policy.rkn_logging = not policy.rkn_logging
            try:
                if self.ddos is not None and self.ddos.installed:
                    client = guard.GuardClient(self.bot.control)
                    self.ddos = await guard.ddos_call(client, getattr(self.bot.state, "ssh", None), guard.ddos_argv("install", policy), 300)
                    if hasattr(self.bot, "ddos_state"):
                        self.bot.ddos_state = self.ddos
                self.bot.state.ddos = policy.to_dict()
                if hasattr(self.bot, "save"):
                    self.bot.save()
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
            action = "logs:v4"
        if action in ("upstream", "upstream_confirm", "upstream_install"):
            if action == "upstream_confirm":
                await self.render(chat_id, msg_id, dscreens.ddos_upstream_screen(self.view(), {}, confirm=True))
                return
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                response = await client._call(getattr(self.bot.state, "ssh", None), guard.RKN_UPSTREAM_SCRIPT, "upstream rkn-guard script", ["install" if action == "upstream_install" else "status"], 240 if action == "upstream_install" else 30)
                data = response.data
                if action == "upstream_install":
                    self.note("dd", "upstream_install", "ok")
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                data = {}
                self.note("dd", "upstream", "fail")
            await self.render(chat_id, msg_id, dscreens.ddos_upstream_screen(self.view(), data))
            return
        if action == "fwdiag":
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                response = await client._call(getattr(self.bot.state, "ssh", None), guard.DDOS_SCRIPT, "ddos script", ["firewall-diagnose"], 45)
                data = response.data
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                data = {}
            await self.render(chat_id, msg_id, dscreens.ddos_firewall_diag_screen(self.view(), data))
            return
        if action == "stats_reset":
            await self.render(chat_id, msg_id, dscreens.ddos_stats_reset_screen(self.view()))
            return
        if action == "stats_reset_confirm":
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            try:
                client = guard.GuardClient(self.bot.control)
                await client._call(getattr(self.bot.state, "ssh", None), guard.DDOS_SCRIPT, "ddos script", ["stats-reset"], 30)
                self.note("dd", "stats_reset", "ok")
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
            action = "logs:top"
        live_kinds = ("service", "update", "v4", "v6", "top")
        start_live = action.startswith("live:") and action.split(":", 1)[1] in live_kinds and bool(msg_id)
        stop_live = action.startswith("live_stop:") and action.split(":", 1)[1] in live_kinds
        if action == "logs" or action in tuple("logs:" + item for item in live_kinds) or start_live or stop_live:
            kind = action.split(":", 1)[1] if ":" in action else "v4"
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            shell = getattr(self.bot.control, "shell", None)
            streaming = bool(start_live and kind in ("v4", "v6") and isinstance(shell, rkn_live.LocalShell) and not shell.escalated)
            cursor = ""
            started_at = 0
            try:
                client = guard.GuardClient(self.bot.control)
                response = await client._call(getattr(self.bot.state, "ssh", None), guard.DDOS_SCRIPT, "ddos script", ["logs-live-snapshot" if streaming else "logs", "--kind=" + kind], 30)
                text = str(response.data.get("text", ""))
                cursor = str(response.data.get("cursor", ""))
                started_at = int(response.data.get("started_at", 0) or 0)
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                text = ""
            logging_enabled = antiddos.Policy.from_dict(self.bot.state.ddos).rkn_logging
            active = start_live and not self.error
            await self.render(chat_id, msg_id, dscreens.ddos_logs_screen(self.view(), text, kind, logging_enabled, live=active, stream=streaming and active))
            if active:
                for live_chat, live_message in list(self.rkn_live_tasks):
                    if live_chat == chat_id:
                        self.stop_rkn_live(live_chat, live_message)
                worker = self.rkn_live_stream(chat_id, msg_id, kind, text, cursor, started_at) if streaming else self.rkn_live(chat_id, msg_id, kind, text)
                self.rkn_live_tasks[(chat_id, msg_id)] = asyncio.create_task(worker)
            return
        if action.startswith("ipscan:"):
            parts = action.split(":", 2)
            await self._scan_ddos_ip(
                chat_id,
                msg_id,
                parts[1] if len(parts) > 1 else "0",
                parts[2] if len(parts) > 2 else "",
            )
            return
        if action == "ips" or action.startswith("ips:"):
            self.ddos_in_ips = True
            page_part = action.split(":", 1)[1] if ":" in action else "0"
            try:
                self.ddos_page = max(0, int(page_part))
            except ValueError:
                self.ddos_page = 0
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            await self.ddos_refresh(probe=False)
            await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view()))
            return
        if action.startswith("ub:") or action.startswith("rb:"):
            parts = action.split(":", 2)
            mode = parts[0]
            page_part = parts[1] if len(parts) > 1 else "0"
            token_part = parts[2] if len(parts) > 2 else ""
            await self._toggle_ddos_ip(chat_id, msg_id, mode, page_part, token_part)
            return
        if action == "ntf":
            new_val = not self.notify.settings.on(notify.KIND_DDOS)
            self.notify.settings.enabled[notify.KIND_DDOS] = new_val
            self.notify.settings.enabled[notify.KIND_PORTSCAN] = new_val
            if new_val:
                self.notify.settings.mute_until = 0.0
            self.save_notify()
            self.note("dd", "ntf", "on" if new_val else "off")
            toast = t("DDOS_BTN_NTF_ON") if new_val else t("DDOS_BTN_NTF_OFF")
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=toast)))
            return
        if action not in ("install", "probe", "rkn", "rkn_sync"):
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(error=t("HOME_NOTICE_UNKNOWN"))))
            return
        if action == "probe":
            if not self.cooled("dd:probe", cooldown):
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DBG_LIMIT"))))
                return
            await self.render(chat_id, msg_id, dscreens.busy(self.view()))
            await self.ddos_refresh(probe=True)
            self.note("dd", "probe", "ok")
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        if action != "rkn" and not self.cooled("dd:" + action, cooldown):
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DBG_LIMIT"))))
            return
        if action == "rkn":
            policy = antiddos.Policy.from_dict(self.bot.state.ddos)
            policy.rkn_enabled = not policy.rkn_enabled
            if self.ddos is not None and self.ddos.installed:
                await self.render(chat_id, msg_id, dscreens.busy(self.view()))
                client = guard.GuardClient(self.bot.control)
                cfg = getattr(self.bot.state, "ssh", None)
                try:
                    self.ddos = await guard.ddos_call(client, cfg, guard.ddos_argv("install", policy), 300)
                    if hasattr(self.bot, "ddos_state"):
                        self.bot.ddos_state = self.ddos
                except Exception as exc:
                    self.error = str(getattr(exc, "message", exc))[:160]
                    self.note("dd", "rkn", "fail")
                    await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
                    return
            self.bot.state.ddos = policy.to_dict()
            if hasattr(self.bot, "save"):
                self.bot.save()
            self.error = ""
            self.note("dd", "rkn", "on" if policy.rkn_enabled else "off")
            label = t("DDOS_BTN_RKN_ON") if policy.rkn_enabled else t("DDOS_BTN_RKN_OFF")
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=label)))
            return
        if action == "rkn_sync":
            await self.render(chat_id, msg_id, dscreens.busy(self.view(), t("DDOS_RKN_SYNCING")))
            try:
                v4_len, v6_len, ok_sources = await self.auto_sync_rkn()
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                self.note("dd", "rkn_sync", "fail")
                await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
                return
            self.error = ""
            msg = t("DDOS_RKN_SYNCED", v4=v4_len, v6=v6_len, sources=ok_sources)
            if self.rkn_sync_errors:
                msg += "\n" + t("DDOS_RKN_PARTIAL", errors=len(self.rkn_sync_errors))
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=msg)))
            return
        await self.render(chat_id, msg_id, dscreens.busy(self.view()))
        client = guard.GuardClient(self.bot.control)
        cfg = getattr(self.bot.state, "ssh", None)
        policy = antiddos.Policy.from_dict(self.bot.state.ddos)
        if action == "install":
            policy.enabled = True
        try:
            argv = guard.ddos_argv(action, policy) if action == "install" else guard.ddos_argv(action)
            await guard.ddos_call(client, cfg, argv, 300)
            if action == "install":
                policy.enabled = True
                self.bot.state.ddos = policy.to_dict()
                if hasattr(self.bot, "save"):
                    self.bot.save()
        except Exception as exc:
            message = str(getattr(exc, "message", exc))
            self.ddos_busy = "busy" in message or getattr(exc, "code", "") == "port_busy"
            self.note("dd", action, "fail")
            self.error = message[:160]
            await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view()))
            return
        self.error = ""
        self.note("dd", action, "ok")
        await self.ddos_refresh(probe=True)
        await self.render(chat_id, msg_id, dscreens.ddos_screen(self.view(notice=t("DDOS_TITLE"))))
