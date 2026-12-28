# GOAL
Цель: завершить отдельную безопасную ветку OBHOD с XHTTP default для новых инбаундов и fail-closed SOCKS5 egress для каждого Xray-инбаунда и FreeTurn-плана.

## Критерии готовности
- [x] Работа идёт в отдельном checkout/ветке, существующий `/home/user/OBHOD` не менялся, готовый XHTTP patch применён на точной базе — evidence: evidence/baseline.txt
- [x] Новые инбаунды создаются с XHTTP default, уже сохранённые RAW/gRPC/XHTTP-профили не меняются — evidence: evidence/xhttp-default-tests.log
- [ ] На экране конкретного Xray-инбаунда есть «Сеть»: direct/proxy, пошаговая настройка SOCKS5 и Back; состояния изолированы по ID и переживают restart/delete — проверка: `evidence/xray-network-tests.log`
- [ ] Xray SOCKS5 проверяет host/port/auth до сохранения, не раскрывает пароль, генерирует отдельный SOCKS outbound и routing по inboundTag; ошибки config-test/apply откатывают конфиг/состояние — проверка: `evidence/xray-socks-tests.log` и реальный `xray run -test`
- [ ] У FreeTurn активный план имеет независимые direct/proxy-настройки, проверяет SOCKS5 и UDP ASSOCIATE; без UDP поддержки показывает предупреждение и не выпускает UDP напрямую — проверка: `evidence/freeturn-socks-tests.log`
- [ ] FreeTurn перехватывает только WireGuard-подсеть плана через отдельные nftables/policy-routing ресурсы и Xray dokodemo-door; TCP/UDP/DNS идут через SOCKS, IPv6 блокируется, отказ Xray/SOCKS fail-closed, restart/direct/delete очищают или восстанавливают ресурсы — проверка: `evidence/freeturn-tproxy-tests.log`
- [ ] EN/RU/ZH тексты и security tests подтверждают отсутствие пароля в UI/log/debug и отсутствие изменений API/stats/block rules других инбаундов — проверка: `evidence/i18n-security-tests.log`
- [ ] Внешний live egress test подтверждает IP SOCKS через реального FreeTurn-клиента — проверка: `evidence/live-egress.md`
- [ ] Финальный прогон с нуля прошёл — evidence: evidence/clean-checkout-tests.log
- [x] Результат упакован и описан — evidence: evidence/delivery-check.log

## Рамки
- Не менять `/home/user/OBHOD`; работать только в `/home/user/OBHOD-PROXY-ROUTING` на отдельной ветке.
- Не добавлять комментарии в код.
- Не сохранять токены/пароли в отчётах, логах, UI/debug или артефактах.
- Ничего не push-ить в удалённый репозиторий.
- Xray upgrade pin не менять без проверки официальных release artifacts/checksums и совместимости.