# Honeypot audit and repair — 2026-11-04

## Scope

This review traced the Telegram honeypot screen through the bot RPC transport, the embedded remote agent, systemd lifecycle, structured log telemetry, fail2ban, notification polling, and the localized Rich screen.

## Findings and repairs

| Severity | Finding | Repair |
|---|---|---|
| Critical | The agent declared protocol 3 but emitted the legacy `ok` / `message` envelope. `XrayControl.parse_response()` therefore read protocol 0 and produced `the core script speaks protocol 0 and the bot expects 3`. | Every command now emits the shared protocol-3 contract: `proto`, `result`, `data` on success and `proto`, `result`, `code`, `msg`, `stage` on failure. Protocol compatibility is exercised through the real bot client path. |
| Critical | The agent is invoked with `python -c`, where `__file__` is absent. The old install unit tried to use `os.path.abspath(__file__)`, so install/lifecycle could not create a valid durable service target. | The bot now attaches a base64-encoded copy of the reviewed agent only to the install command. The agent validates and atomically writes it as root-owned mode `0700` at `/usr/local/lib/obhod/honeypot_agent.py`; the unit uses that fixed path. |
| High | The old service could accept a partial port bind and remain alive, while the status check treated any listener on a configured port as the honeypot. A real unrelated service could be reported as a running decoy. | Install preflights every port; service startup is all-or-nothing; status requires the unit, config, durable agent, and `systemctl is-active`. |
| High | The default self-check attempted port 2222, colliding with a running honeypot. It also echoed raw log lines before the JSON answer. | Self-check now uses a loopback ephemeral port unless a port is explicitly supplied, returns one clean protocol response, and does not touch the installed listener. |
| High | The fail2ban filter required whitespace after `event=...`; legitimate terminal events such as `reset` or `throttled` without additional fields were not matched. | The filter now accepts either whitespace or end-of-line, preserving the strict field order and matching every structured honeypot touch. |
| Medium | The log file could inherit permissive creation mode, telemetry read the beginning rather than the tail of a large log, and unverified rows could reach summaries. | The fixed fail2ban log path is written with mode `0600`; telemetry reads a bounded final chunk, accepts only agent-owned structured rows, and preserves recent observations. |
| Medium | Runtime configuration and arguments were weakly validated; positional/unknown arguments could be silently ignored and custom log paths could break the fail2ban contract. | Command flags are allowlisted, numeric limits are bounded, bind addresses are parsed as IP literals, and the honeypot log path is fixed to `/var/log/obhod/honeypot.log`, the same file used by the fail2ban jail. |
| UX / safety | The Telegram screen asserted that every touch caused a seven-day ban even when fail2ban was absent or its honeypot jail was not armed. | Honeypot refresh now checks the fail2ban jail and renders an explicit localized `armed`, `not armed`, or unknown state. The seven-day claim is only shown when the jail is active. |

## Resulting runtime contract

- The supported service unit executes:
  - `/usr/bin/env python3 /usr/local/lib/obhod/honeypot_agent.py serve --config=/etc/obhod/honeypot.json`
- Installation is fail-closed if systemd is unavailable, any selected decoy port is unavailable, the packaged agent is malformed, the service does not become active, or a configuration value is unsafe.
- The daemon does not proxy, execute, or forward client traffic. It records bounded structured events, hashes captured password-like values, and closes the connection.
- The default decoy ports remain `2222, 2323, 2121, 8081, 6379`.
- The fail2ban integration is intentionally tied to `/var/log/obhod/honeypot.log`; changing that path is rejected so the display and jail cannot silently diverge.
- Notifications now reach `BOT.app.notify_poll()` through the repaired protocol and continue to be deduplicated by the existing notification centre.

## Deployment note

Existing installations created by the old agent must be repaired by deploying this build and using **Honeypot → Install and start** once. That action replaces the invalid legacy unit target with the durable agent file and refreshes the systemd unit. The fail2ban protection screen must also show the `obhod-honeypot` jail as armed; the Honeypot screen now exposes that prerequisite instead of claiming a ban when it is unavailable.

## Verification completed in the workspace

- Direct protocol probes for `status`, error handling, and `selfcheck` through `BOT.shell.agent_argv()` and `BOT.xrayrpc.parse_response()`.
- End-to-end `GuardClient` / `XrayControl` invocation against the actual embedded agent source.
- Durable-agent install simulation covering source persistence, modes, generated unit, systemd command ordering, and active-state verification.
- File-entrypoint service smoke test using a temporary persisted agent, isolated config, loopback decoy, and real connection.
- Lifecycle regressions for all-or-nothing port binding and self-check isolation from a running decoy.
- Structured-log, safe tail, private mode, fail2ban-filter, notification UI, localization, and malformed-input regressions.
- Full project test suite, Python compilation, pyflakes, i18n audit, shell syntax checks, and watchdog policy/integrity verification are recorded with the delivery build.

No production server was modified during the workspace audit. The archive contains the reviewed source, tests, and this report for deployment.
