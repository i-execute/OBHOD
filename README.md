<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="Storage/readme/hero-dark.svg">
    <img src="Storage/readme/hero-light.svg" width="880" alt="OBHOD. Dual-core network control for Linux. Xray and FreeTurn, managed from Telegram and the terminal.">
  </picture>
</p>

<p align="center">
  <a href="#dual-core">Cores</a> · <a href="#network-architecture">Architecture</a> · <a href="#control-plane">Control</a> · <a href="#install">Install</a> · <a href="#clients">Clients</a> · <a href="https://t.me/I_execute">Telegram</a>
</p>

## Dual core

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="Storage/readme/cores-dark.svg">
    <img src="Storage/readme/cores-light.svg" width="880" alt="Two equal connection cores: Xray VLESS over REALITY or TLS; FreeTurn WireGuard over VK TURN.">
  </picture>
</p>

OBHOD manages two independent connection families on the same Linux server. Xray provides managed VLESS inbounds, including post-quantum REALITY/TLS options. FreeTurn provides a managed WireGuard plan over VK call TURN relays. Both share the owner-operated Telegram interface and terminal tooling.

## Network architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="Storage/readme/architecture-dark.svg">
    <img src="Storage/readme/architecture-light.svg" width="880" alt="Client traffic enters the selected Xray inbound or FreeTurn plan, with current-server or SOCKS5 egress selected per connection. The owner manages OBHOD through Telegram MTProto or the terminal.">
  </picture>
</p>

Open **Network** on a specific Xray inbound or FreeTurn plan to select its exit. SOCKS5 credentials are optional; automatic direct fallback is **off by default**. Managed Xray and systemd WireGuard support the optional fallback and health checks described in [EGRESS](docs/EGRESS.md). FreeTurn's transparent proxy integration is not a generic Docker or external WireGuard feature.

## Control plane

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="Storage/readme/operations-dark.svg">
    <img src="Storage/readme/operations-light.svg" width="880" alt="Shared operations: connection status and verified proxy health, Xray subscriptions through Tailscale Funnel, native nftables protection, scoped exceptions, source update scheduling, and owner controls.">
  </picture>
</p>

- **Subscriptions:** stable keyed Tailscale URL and manual name; per-profile route labels and verified country flags update on client refresh. Aggregate links belong in the owner's private bot chat. [Subscription guide](docs/TELETHON.md#dynamic-subscription-names)
- **Protection:** native nftables scanner/flood controls, scoped relay exceptions and manual bans, validated source snapshots, bounded logs and an independent RKN update timer. Observed FreeTurn peers and manual VK ASN-prefix restriction are separate operations. [Guard guide](docs/RKN.md)
- **Operations:** Telethon MTProto, private session storage, English/Russian/Chinese interface, service and credential setup from the terminal. [Runtime guide](docs/TELETHON.md)

Protection is not a guarantee against lockout: keep an out-of-band console, verify the live firewall and explicitly review/reapply a legacy guard schema before reboot. Network labels reflect recent server-side evidence, not proof of client data-plane connectivity.

## Install

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="Storage/readme/install-dark.svg">
    <img src="Storage/readme/install-light.svg" width="880" alt="Installation on a systemd Linux host with Python 3.13 or newer. Setup, configure Telegram owner credentials and manage the installed service with the terminal interface.">
  </picture>
</p>

Requires root on a systemd Linux host with Python 3.13 or newer. Review the installer from this repository before running it.

```bash
curl -fsSL https://raw.githubusercontent.com/i-execute/OBHOD/main/get.sh | sudo bash
```

To use a reviewed local checkout instead:

```bash
git clone https://github.com/i-execute/OBHOD.git
cd OBHOD
sudo bash Storage/obhod_install.sh install
sudo obhod
```

For an existing installation, make a private configuration/state backup first, then use `sudo bash Storage/obhod_install.sh update` from the reviewed checkout. Do not select a full wipe for a normal upgrade. Keep inline mode enabled in BotFather. The installer stores the runtime in `/opt/obhod`, state in `/var/lib/obhod`, and credentials in `/etc/obhod/obhod.env` with mode `0600`; it manages `obhod.service`. See the [migration guide](docs/TELETHON.md#upgrade-and-state) for private sessions and update behavior.

## Clients

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="Storage/readme/clients-dark.svg">
    <img src="Storage/readme/clients-light.svg" width="880" alt="Client recommendations: INCY for VLESS; turn-proxy-android for FreeTurn on Android; vk-turn-proxy-ios for FreeTurn on iOS.">
  </picture>
</p>

| Core | Platform | Client |
| --- | --- | --- |
| Xray / VLESS | Available platforms | [INCY](https://github.com/INCY-DEV/incy-platforms) |
| FreeTurn | Android | [turn-proxy-android](https://github.com/hackdiaz-dev/turn-proxy-android) |
| FreeTurn | iOS | [vk-turn-proxy-ios](https://github.com/anton48/vk-turn-proxy-ios) |

Use the client project's own installation and compatibility instructions. Legacy Xray client `mux` settings are retained for older clients; Xray 26.12.22 ignores that legacy field, so do not assume multiplexing is enabled in the new core. For iOS, the upstream [SRTP-WRAP-S setup](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md) documents FreeTurn compatibility; the automatic OBHOD link import is not verified, so configure it manually if needed. Local tests do not establish native device compatibility or live server reachability.

## Releases and verification

The GitHub releases API is consulted for stable component releases; if unavailable or rate-limited the recommended pinned fallback is used. A latest release without a verifiable checksum is refused. Shared Xray upgrades validate existing managed Xray and FreeTurn proxy configurations before publishing the candidate. A running process is not upgraded until its service is restarted; incompatible legacy FreeTurn configurations must first be reviewed and reapplied on the current core. The current minimum versions, fallback releases and checksums are maintained in [`BOT/release_versions.py`](BOT/release_versions.py); no GitHub token is required for component discovery.

<p align="center">
  <a href="docs/EGRESS.md">Per-connection exit</a> · <a href="docs/TELETHON.md">Telethon and subscriptions</a> · <a href="docs/RKN.md">RKN protection</a> · <a href=".github/workflows/ci.yml">CI</a> · <a href=".github/workflows/readme.yml">README generator</a>
</p>

The README cards are generated in JavaScript with light and dark SVG variants. Repository validation and protected-file checks run separately from deployment; verify your public Tailscale endpoint, clients and network policy on a test server before production use.

<sub>Native RKN scanner-subnet protection is inspired by <a href="https://github.com/Flecksis/rkn-guard">rkn-guard</a> by <a href="https://github.com/Flecksis">Flecksis</a>. The optional pinned v3.0.0 binary is a diagnostic helper, not the active OBHOD backend.</sub>
