from __future__ import annotations

from .. import antiddos, dscreens, guard, ipscan, portguard
from ..rkn_protected import overlaps_protected


class DdosPolicyOperations:
    async def ddos_refresh(self, probe: bool = False) -> None:
        client = guard.GuardClient(self.bot.control)
        cfg = getattr(self.bot.state, "ssh", None)
        try:
            self.ddos = await guard.ddos_call(client, cfg, guard.ddos_argv("status"), 120)
        except Exception as exc:
            self.ddos = None
            self.error = str(getattr(exc, "message", exc))[:160]
        if probe:
            try:
                allow = portguard.protected_ports(self.bot.state) + [int(getattr(self.bot.state.xray, "api_port", 0) or 0)]
                freeturn_ports = self.bot.state.freeturn.active_listen_ports()
                self.ddos_exposure = await guard.ddos_exposure(client, cfg, allow, freeturn_ports)
            except Exception as exc:
                self.ddos_exposure = []
                self.error = str(getattr(exc, "message", exc))[:160]

    async def _mutate_ddos_entries(self, chat_id: int, field_name: str, raw_value: str, *, allow_private: bool) -> None:
        t = self.tr()
        token = str(raw_value or "").strip()
        policy = antiddos.Policy.from_dict(self.bot.state.ddos)
        items = list(getattr(policy, field_name) or [])
        target_screen = dscreens.ddos_ips_screen if self.ddos_in_ips else dscreens.ddos_screen
        if token.lower() in {"clear", "none", "reset"}:
            items = []
            notice = "%s: 0" % field_name
        else:
            remove_explicit = token.startswith("-")
            if token[:1] in {"+", "-"}:
                token = token[1:].strip()
            cleaned = antiddos.clean_ban_entry(token) if field_name == "manual_bans" else antiddos.clean_entry(token, allow_private=allow_private)
            if not cleaned or (allow_private and antiddos.is_forbidden_exemption(cleaned)):
                await self.bot.send(chat_id, target_screen(self.view(error=t("DDOS_BAD_ENTRY"))))
                return
            removing = remove_explicit or cleaned in items
            if not allow_private and not removing and overlaps_protected(cleaned, self.bot.state):
                await self.bot.send(chat_id, target_screen(self.view(error=t("DDOS_PROTECTED_ENTRY"))))
                return
            if removing:
                items = [entry for entry in items if entry != cleaned]
                notice = "-%s" % cleaned
            else:
                if len(items) >= antiddos.MAX_CUSTOM_ENTRIES:
                    await self.bot.send(chat_id, target_screen(self.view(error=t("DDOS_LIST_FULL"))))
                    return
                items.append(cleaned)
                notice = "+%s" % cleaned
                if field_name == "manual_bans":
                    policy.rkn_allow = [entry for entry in policy.rkn_allow if entry != cleaned]
                    policy.unbanned = [entry for entry in policy.unbanned if entry != cleaned]
                elif field_name == "rkn_allow":
                    policy.manual_bans = [entry for entry in policy.manual_bans if entry != cleaned]
        setattr(policy, field_name, items)
        policy.normalise()
        if self.ddos is not None and self.ddos.installed:
            client = guard.GuardClient(self.bot.control)
            cfg = getattr(self.bot.state, "ssh", None)
            try:
                self.ddos = await guard.ddos_call(client, cfg, guard.ddos_argv("install", policy), 240)
                if hasattr(self.bot, "ddos_state"):
                    self.bot.ddos_state = self.ddos
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                self.note("dd", field_name, "fail")
                await self.bot.send(chat_id, target_screen(self.view()))
                return
        elif self.ddos is not None:
            self.ddos.policy = policy
        self.bot.state.ddos = policy.to_dict()
        if hasattr(self.bot, "save"):
            self.bot.save()
        self.note("dd", field_name, notice)
        await self.bot.send(chat_id, target_screen(self.view(notice=notice)))

    def _resolve_ddos_token(self, token: str) -> str:
        raw = str(token or "").strip()
        return "" if raw.startswith("@") else raw

    async def _toggle_ddos_ip(self, chat_id: int, msg_id: int, mode: str, page_str: str, token: str) -> None:
        t = self.tr()
        try:
            self.ddos_page = max(0, int(page_str or "0"))
        except ValueError:
            self.ddos_page = 0
        self.ddos_in_ips = True
        target = self._resolve_ddos_token(token)
        allow_priv = mode == "ub"
        cleaned = antiddos.clean_ban_entry(target) if mode == "rb" else antiddos.clean_entry(target, allow_private=allow_priv)
        if not cleaned or (mode == "ub" and antiddos.is_forbidden_exemption(cleaned)):
            await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view(error=t("DDOS_BAD_ENTRY"))))
            return
        if mode == "rb" and overlaps_protected(cleaned, self.bot.state):
            await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view(error=t("DDOS_PROTECTED_ENTRY"))))
            return
        records = self.ddos.ip_records() if self.ddos is not None else []
        if not any(item.address == cleaned and item.blocked == (mode == "ub") for item in records):
            await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view(error=t("DDOS_IP_STALE"))))
            return
        policy = antiddos.Policy.from_dict(self.bot.state.ddos)
        if mode == "ub":
            policy.manual_bans = [item for item in policy.manual_bans if item != cleaned]
            if cleaned not in policy.rkn_allow:
                if len(policy.rkn_allow) >= antiddos.MAX_CUSTOM_ENTRIES:
                    await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view(error=t("DDOS_LIST_FULL"))))
                    return
                policy.rkn_allow.append(cleaned)
            policy.unbanned = [cleaned, *[item for item in policy.unbanned if item != cleaned]][:64]
            cmd_name = "unban"
            toast = t("DDOS_TOAST_UNBANNED", ip=cleaned)
        else:
            policy.rkn_allow = [item for item in policy.rkn_allow if item != cleaned]
            policy.unbanned = [item for item in policy.unbanned if item != cleaned]
            if cleaned not in policy.manual_bans:
                if len(policy.manual_bans) >= antiddos.MAX_CUSTOM_ENTRIES:
                    await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view(error=t("DDOS_LIST_FULL"))))
                    return
                policy.manual_bans.append(cleaned)
            cmd_name = "reban"
            toast = t("DDOS_TOAST_REBANNED", ip=cleaned)
        policy.normalise()
        if self.ddos is not None and self.ddos.installed:
            client = guard.GuardClient(self.bot.control)
            cfg = getattr(self.bot.state, "ssh", None)
            try:
                self.ddos = await guard.ddos_call(client, cfg, [cmd_name, "--ip=" + cleaned], 120)
                if hasattr(self.bot, "ddos_state"):
                    self.bot.ddos_state = self.ddos
            except Exception as exc:
                self.error = str(getattr(exc, "message", exc))[:160]
                self.note("dd", cmd_name, "fail")
                await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view()))
                return
        elif self.ddos is not None:
            if mode == "ub":
                for bucket in ("syn_flood", "conn_flood", "udp_flood", "icmp_flood", "scan"):
                    cur = list(getattr(self.ddos, bucket, []) or [])
                    if cleaned in cur:
                        setattr(self.ddos, bucket, [item for item in cur if item != cleaned])
            self.ddos.policy = policy
        self.bot.state.ddos = policy.to_dict()
        if hasattr(self.bot, "save"):
            self.bot.save()
        self.note("dd", cmd_name, cleaned)
        await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view(notice=toast)))

    async def _scan_ddos_ip(self, chat_id: int, msg_id: int, page_str: str, raw_target: str) -> None:
        t = self.tr()
        try:
            self.ddos_page = max(0, int(page_str or "0"))
        except ValueError:
            self.ddos_page = 0
        self.ddos_in_ips = True
        target = ipscan.scan_ip(raw_target)
        records = self.ddos.ip_records() if self.ddos is not None else []
        if not target or target not in {ipscan.ip_target(item.address) for item in records}:
            await self.render(chat_id, msg_id, dscreens.ddos_ips_screen(self.view(error=t("IPSCAN_ERR_BAD"))))
            return
        repeat = f"dbg:dd:ipscan:{self.ddos_page}:{target}"
        await self.bot.run_callback_ipscan(
            None,
            chat_id,
            msg_id,
            target,
            back=f"dbg:dd:ips:{self.ddos_page}",
            retry=repeat,
        )
