from __future__ import annotations

import asyncio
from typing import Any

from .. import antiddos, guard, network_input
from ..rkn_protected import protected_ips
from ..rkn_transaction import SourceUpdate, policy_matches, read_committed_cache, verify_status


class RknSourceOperations:
    def _protected_rkn_ips(self) -> list[str]:
        return protected_ips(getattr(self.bot, "state", None))

    def rkn_source_cache(self) -> dict[str, Any]:
        path = getattr(getattr(self.bot, "store", None), "path", None)
        return read_committed_cache(path.parent) if path else {}

    def record_rkn_schedule(self, schedule: dict[str, Any]) -> None:
        fields = antiddos.Status.from_dict({"timer_active": schedule.get("active"), "timer_active_known": schedule.get("active_known"),
                                            "timer_configured": schedule.get("configured"), "timer_confirmed": schedule.get("confirmed"),
                                            "timer_absent": schedule.get("absent"), "timer_mode": schedule.get("mode"),
                                            "timer_token": schedule.get("token")})
        for current in (self.ddos, getattr(self.bot, "ddos_state", None)):
            if current is not None:
                for name in ("timer_active", "timer_active_known", "timer_configured", "timer_confirmed", "timer_absent", "timer_mode", "timer_token"):
                    setattr(current, name, getattr(fields, name))

    async def auto_sync_rkn(self, *, automatic: bool = False) -> tuple[int, int, int]:
        path = getattr(getattr(self.bot, "store", None), "path", None)
        if not path:
            raise antiddos.DDoSerror("RKN source cache directory is unavailable")
        self.rkn_sync_errors = []
        try:
            with SourceUpdate(path.parent) as transaction:
                return await network_input.finish_transaction(self._auto_sync_rkn(transaction, automatic=automatic))
        except (OSError, ValueError, UnicodeError):
            raise antiddos.DDoSerror("RKN source cache transaction could not be confirmed; inspect existing protection") from None

    async def _auto_sync_rkn(self, transaction: SourceUpdate, *, automatic: bool) -> tuple[int, int, int]:
        policy = antiddos.Policy.from_dict(getattr(self.bot.state, "ddos", {}))
        if not policy.enabled or not policy.rkn_enabled:
            raise antiddos.DDoSerror("RKN source update is disabled")
        client = guard.GuardClient(self.bot.control)
        cfg = getattr(self.bot.state, "ssh", None)
        observed = await guard.ddos_call(client, cfg, ["status"], 60)
        digest = verify_status(observed, policy)
        if automatic and not self._confirmed_absent_schedule(observed):
            raise antiddos.DDoSerror("RKN automatic update cancelled: schedule is not confirmed absent")
        protected = self._protected_rkn_ips()
        extra = antiddos.exempt_entries([*protected, *policy.allow_entries()])
        v4, v6, ok_sources, errors = await asyncio.to_thread(transaction.fetch, policy, extra, 10.0)
        self.rkn_sync_errors = list(errors)
        transaction.validate(policy, extra, v4, v6, ok_sources, errors)
        if automatic:
            latest = await guard.ddos_call(client, cfg, ["status"], 60)
            verify_status(latest, policy, digest)
            if not self._confirmed_absent_schedule(latest):
                raise antiddos.DDoSerror("RKN automatic update cancelled: schedule changed")
        current = antiddos.Policy.from_dict(getattr(self.bot.state, "ddos", {}))
        if not policy_matches(current, policy) or self._protected_rkn_ips() != protected:
            raise antiddos.DDoSerror("RKN policy or protected endpoints changed during update; retry")
        transaction.prepare()
        zhex = antiddos.encode_rkn_zhex(v4, v6)
        args = ["rkn-sync", "--rkn_zhex=-", "--expected_policy_sha=" + digest]
        if automatic:
            args.append("--expected_schedule=absent")
        status = await guard.ddos_call(client, cfg, args, 240, stdin=zhex.encode("ascii"))
        verify_status(status, policy, digest, (len(v4), len(v6)))
        transaction.commit()
        self.ddos = status
        if hasattr(self.bot, "ddos_state"):
            self.bot.ddos_state = status
        self.note("dd", "rkn_sync", "%d+%d" % (len(v4), len(v6)))
        return len(v4), len(v6), ok_sources

    @staticmethod
    def _confirmed_absent_schedule(status: antiddos.Status) -> bool:
        return status.timer_absent is True and status.timer_configured is False and status.timer_active is False and status.timer_token == "absent"
