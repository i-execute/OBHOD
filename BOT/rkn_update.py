from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from . import antiddos
from .store import Store, StoreError
from .rkn_protected import protected_ips
from .rkn_transaction import SourceUpdate, policy_matches, verify_status


def main(argv: list[str] | None = None) -> int:
    args = list(argv or ())
    if args not in ([], ["--scheduled"]):
        print("invalid RKN update arguments", file=sys.stderr)
        return 2
    scheduled = bool(args)
    state_dir = Path(os.environ.get("OBHOD_STATE_DIR", "/var/lib/obhod"))
    if not state_dir.is_absolute() or ".." in state_dir.parts:
        print("invalid state directory", file=sys.stderr)
        return 2
    store = Store(state_dir / "state.json")
    try:
        raw = store.read_raw()
    except StoreError:
        print("state unavailable; existing protection left intact", file=sys.stderr)
        return 2
    policy = antiddos.Policy.from_dict(raw.get("ddos"))
    if not policy.enabled or not policy.rkn_enabled:
        print("RKN update skipped: disabled")
        return 0
    try:
        with SourceUpdate(state_dir) as transaction:
            return apply_update(store, transaction, scheduled=scheduled)
    except (antiddos.DDoSerror, OSError, ValueError, UnicodeError):
        print("RKN update or cache transaction could not be confirmed; inspect existing protection", file=sys.stderr)
        return 2


def apply_update(store: Store, transaction: SourceUpdate, *, scheduled: bool = False) -> int:
    try:
        raw = store.read_raw()
    except StoreError:
        print("state unavailable; existing protection left intact", file=sys.stderr)
        return 2
    policy = antiddos.Policy.from_dict(raw.get("ddos"))
    if not policy.enabled or not policy.rkn_enabled:
        print("RKN update skipped: disabled")
        return 0
    source = Path(__file__).resolve().parent.parent / "Storage" / "remote" / "ddos_agent.py"
    try:
        check = subprocess.run([sys.executable, str(source), "status"], capture_output=True, timeout=60, check=False)
        response = json.loads(check.stdout.decode("utf-8"))
        if check.returncode != 0 or not isinstance(response, dict) or not response.get("ok"):
            raise ValueError("status unavailable")
        status = antiddos.Status.from_dict(response.get("data"))
        digest = verify_status(status, policy)
        schedule_token = status.timer_token if scheduled and status.timer_confirmed is True and status.timer_active is True and status.timer_mode in {"hours", "calendar"} else ""
        if scheduled and (len(schedule_token) != 64 or not status.timer_configured):
            raise ValueError("scheduled update is not confirmed")
    except (OSError, ValueError, antiddos.DDoSerror, subprocess.SubprocessError):
        print("firewall policy unavailable or inconsistent; existing protection left intact", file=sys.stderr)
        return 2
    protected = protected_ips(raw)
    extra = antiddos.exempt_entries([*protected, *policy.allow_entries()])
    v4, v6, count, errors = transaction.fetch(policy, extra)
    for item in errors:
        print(item[:160], file=sys.stderr)
    try:
        transaction.validate(policy, extra, v4, v6, count, errors)
    except antiddos.DDoSerror:
        print("incomplete source candidate; existing protection left intact", file=sys.stderr)
        return 2
    if scheduled:
        try:
            check = subprocess.run([sys.executable, str(source), "status"], capture_output=True, timeout=60, check=False)
            response = json.loads(check.stdout.decode("utf-8"))
            if check.returncode != 0 or not isinstance(response, dict) or not response.get("ok"):
                raise ValueError("status unavailable")
            observed = antiddos.Status.from_dict(response.get("data"))
            verify_status(observed, policy, digest)
            if not observed.timer_confirmed or not observed.timer_active or observed.timer_token != schedule_token:
                raise ValueError("schedule changed")
        except (OSError, ValueError, antiddos.DDoSerror, subprocess.SubprocessError):
            print("RKN schedule changed or unavailable; update cancelled", file=sys.stderr)
            return 2
    try:
        latest = store.read_raw()
        current = antiddos.Policy.from_dict(latest.get("ddos"))
    except StoreError:
        print("state changed or unavailable; update cancelled", file=sys.stderr)
        return 2
    if not policy_matches(current, policy) or protected_ips(latest) != protected:
        print("policy or protected endpoints changed during update; update cancelled", file=sys.stderr)
        return 2
    transaction.prepare()
    args = [sys.executable, str(source), "rkn-sync", "--rkn_zhex=-", "--expected_policy_sha=" + digest]
    if schedule_token:
        args.append("--expected_schedule=" + schedule_token)
    try:
        result = subprocess.run(args, input=antiddos.encode_rkn_zhex(v4, v6).encode("ascii"), capture_output=True, timeout=240, check=False)
        response = json.loads(result.stdout.decode("utf-8"))
        if result.returncode != 0 or not isinstance(response, dict) or not response.get("ok"):
            raise ValueError("agent update failed")
        verify_status(antiddos.Status.from_dict(response.get("data")), policy, digest, (len(v4), len(v6)))
    except (OSError, ValueError, antiddos.DDoSerror, subprocess.SubprocessError):
        print("agent update could not be confirmed; source cache retained", file=sys.stderr)
        return 2
    transaction.commit()
    print("source updates: %d; IPv4: %d; IPv6: %d" % (count, len(v4), len(v6)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
