# PROGRESS
## 2026-11-04 старт (session date)
- Отдельный чистый clone создан из `origin/main` на `3719ad7`, ветка `local/xray-socks-routing`; готовый XHTTP patch применён успешно. Ветка `/home/user/OBHOD` не затронута.
- Прочитан skill `go-to-goal`; `init.sh` выполнен. Цель и проверяемый чеклист записаны в `GOAL.md`.
- Рекогносцировка подтвердила один текущий `FtConfig` в модели FreeTurn, per-inbound Xray deployments, удалённые агенты `Storage/remote/freeturn_agent.py` и `Storage/remote/xray_agent.py`.
- Есть Python/pytest и `ip`; нет локального Xray binary, `nft` и pyflakes; сетевые connector/search tools доступны.
- Изучены официальные Xray SOCKS outbound docs и ядро Linux TPROXY docs. Переключение версии не делается без официальной проверки; результаты web search содержат release даты после session date.
- Первый targeted pytest остановился при collection: отсутствует `goygram`; зависимости `requirements.txt` + `requirements-dev.txt` установлены в исключённый из snapshot `.venv`.
- Повторный запуск `.venv/bin/pytest -q tests/test_xray.py tests/test_xray_dpi.py tests/test_xhttp.py` прошёл; baseline сохранён в `evidence/xhttp-default-tests.log`.
- Commit `804dcad` зафиксировал три файла перенесённого XHTTP patch на новой ветке; остальные source changes ещё отсутствуют.
- XHTTP default перенесён в новые Xray object/wizard/custom flows; `from_dict` legacy fallback оставлен RAW; меню помечает XHTTP как default. Targeted xray/panel/xscreens/XHTTP/i18n tests прошли (216 tests), pyflakes/compileall/diff-check прошли.
- GOAL criteria 1–2 закрыты с evidence; exact-base patch provenance and protected checkout recorded, XHTTP default regression suite is green.
→ делаю: добавить SOCKS5 endpoint model, protocol probe and per-inbound Xray outbound/routing generation; двигает пункт: Xray SOCKS egress по inbound.
