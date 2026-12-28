# NOTES

## Окружение
- Session date из system context: 2026-11-04; `date` внутри sandbox показывает 2026-12-27 UTC. Для интерпретации актуальности использовать session date.
- Linux x86_64, Python 3.13.18; git есть; pytest установлен; pyflakes/telegram/Xray/nft в PATH отсутствуют. `ip` установлен.
- Рабочая копия: `/home/user/OBHOD-PROXY-ROUTING`, `local/xray-socks-routing`, база `3719ad7`.
- Существующий `/home/user/OBHOD` намеренно не трогать. `/home/user/OBHOD-ARTICLE-XHTTP` сейчас snapshot без `.git`; его изменения перенесены как patch из `/home/user/deliveries/OBHOD-XHTTP-OUT-OF-BOX-3719ad7.patch`.
- Web search доступен. Официальный Xray SOCKS docs описывают простой outbound `address/port/user/pass`; Linux kernel docs требуют TPROXY + fwmark policy route + local route. Локальный `nft`/Xray отсутствует.

## Допущения
- Репозиторий моделирует один активный FreeTurn `FtConfig`; настройки proxy будут храниться в этом config как настройки текущего плана, без выдумывания второго списка параллельных FreeTurn-серверов.
- Для FreeTurn SOCKS endpoint доступен с хоста приложения/сервера; тесты будут покрывать SOCKS5 greeting, RFC1929 и UDP ASSOCIATE локальным mock. Реальный клиент/IP-check зависит от внешнего endpoint и клиента.
- Если UDP ASSOCIATE не отвечает, TCP-прокси можно сохранить с warning, но UDP остаётся перехваченным и не получает direct fallback.
- FreeTurn transparent path будет отдельным Xray daemon/config и отдельными nftables/ip rule/table ресурсами, не перезаписывая Xray global config или obhod_ddos.
- IPv6 для proxy-enabled FreeTurn плана будет заблокирован на forwarding path, а не выпускаться direct.

## Решения
- Xray per-inbound settings используют nested SOCKS5 model внутри конкретного `XrayInbound`; tag детерминирован от inbound ID и route rule ограничен этим inboundTag.
- Пароль хранится в существующем state (его atomic writer использует mode 0600) и root-only remote Xray config; никогда не рендерится в UI, audit/debug text или logs. Ошибки probe будут обобщёнными.
- Изменения UI и состояние сохраняются только после валидации/применения там, где это безопасно; invalid `xray run -test` не должен менять remote config или local state.
- Официальный Xray release page search вернул релизы с датами после session date; не обновлять pinned release до появления проверяемого release, доступного на 2026-11-04.
