# GOAL

Подготовить текущую рабочую ветку OBHOD к немедленному review и push в GitHub: дать пользователю работающие и безопасно объяснённые инструменты RKN/Anti-DDoS, завершённую навигацию экранов и согласованный интерфейс на английском, русском и китайском.

## Release scope

- Native `nftables` Anti-DDoS/RKN protection is installable, observable and manageable from **Tools → Anti-DDoS**: source lists and last-good cache, allowlists/exceptions/manual bans, safe diagnostics, bounded logs/statistics, an explicit rule reapply/recovery flow, and scheduled source updates.
- The installer copies every required agent and updater, reports an activation failure instead of claiming protection is active, and creates and removes its RKN update/statistics units together with the installation.
- Every related bot route has a usable screen, bounded Telegram callback/UI output, safe confirmation for disruptive recovery/download actions, and matching `en`, `ru`, and `zh` catalog keys/placeholders.
- The RKN-Guard v3 binary download remains an explicitly separate, pinned and verified diagnostic tool; it does not silently switch the active firewall backend or alter rules.
- Release documentation, GitHub Actions and local commands describe the code that is actually shipped. The push gate is the full test suite, i18n audit, watchdog policy/baseline verification, lint, whitespace check, and a credential review.

## Boundaries

- Preserve accumulated working-tree changes; do not reset, discard, live-deploy, or expose credentials, URLs, keys, or user state.
- The audit-only lifecycle/RKN candidate outside this repository is not a production integration. Do not claim power-loss or host-wide transactional guarantees that the shipped implementation has not established.
- Keep the project reviewable: document limitations and operational recovery steps instead of hiding failed checks or unsafe actions.
