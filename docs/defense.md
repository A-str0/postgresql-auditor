# Проверка синтетического стенда

Это памятка для оператора. Не используйте сценарии `demo/` с реальной базой, журналами или паролями. Установка, реквизиты стенда и подготовка образов описаны в [развёртывании](deployment.md).

## Пять минут после запуска

1. **0:00–0:45 — Покрытие.** Откройте <http://127.0.0.1:18080/>. Покажите независимые состояния PostgreSQL и Loki, времена успешных чтений и отдельно оговорку о полноте. На «Сессиях» откройте «События сеанса» у наблюдаемого тестового сеанса, если его подключение уже прочитано из Loki. Сравните с общей историей: короткий сеанс может попасть только туда.
2. **0:45–1:45 — Права.** На «Правах» найдите блок чувствительных таблиц: `demo_admin` в списке SUPERUSER, `fixture.sample` задана оператором. Найдите роль `demo_nested`: `SELECT` от `demo_parent` по цепочке наследования, `REFERENCES` из `PUBLIC`. Для `demo_noinherit` тот же `SELECT` не вытекает из членства. Настройки будущих объектов — отдельная таблица. `AUDITOR_TEST_DEMO=1 dotnet test tests/Auditor.Tests` сверяет поддерживаемые права со встроенными функциями PostgreSQL.
3. **1:45–3:00 — Событие и объяснение.** После `bash demo/smoke.sh --full` откройте «Предупреждения», найдите `wide-update` для `accept_….evidence`, покажите причину и перейдите по ссылке в нормализованную историю. В отдельном событии проверьте подпись `application_name` (если доступна) и ссылку на текущий каталог, а на обзоре — топ записей DDL/WRITE за выбранный период. Рядом `DROP TABLE` одноразовой таблицы и правило изменения прав. Откройте [PostgreSQL Audit Demo](http://127.0.0.1:13000/d/postgres-audit-demo) в Grafana: отдельно подключения и завершения, ошибки входа и действия pgAudit. Если нужно найти конкретную запись, в Explore выберите **Demo PostgreSQL logs** и используйте `{job="postgres-audit",source="demo"} |= "smoke_…"` с маркером из `PASS … (smoke_…)`. Smoke проверяет нативное эхо в исходном файле и ровно две записи pgAudit (DDL и WRITE) с маркером в Loki и Auditor, без повторного учёта эха. SQL виден в синтетическом сыром журнале Grafana, не в Auditor. Запись и предупреждение не подтверждают результат, коммит или атаку.
4. **3:00–4:15 — Отказ Loki.** `docker compose -f compose.demo.yml stop loki`. Дождитесь, пока «Покрытие» покажет недоступность Loki и рабочий PostgreSQL; в истории останутся сохранённые записи, у снимка прав нет признака устаревания. Не делайте вывод «нет событий» из недоступности источника.
5. **4:15–5:00 — Восстановление.** `docker compose -f compose.demo.yml start loki`. Дождитесь здорового состояния; предупреждения переживают `docker compose -f compose.demo.yml restart auditor`. В полном автоматическом прогоне также останавливается PostgreSQL, проверяется устаревание снимка и догон истории после восстановления Loki.

Если задан `COMPOSE_PROJECT_NAME`, свои порты `DEMO_*_PORT` или дополнительный `-f demo/compose.isolated.yml`, используйте те же настройки для управления стеком и smoke (для дополнительного файла задайте `DEMO_ISOLATED=1`). `--full` рассчитан на одноразовый полный стек, не на рабочие сервисы: он выполняет операции администратора только в синтетической БД и останавливает/запускает контейнеры. Интервал ожидания проверок можно увеличить через `SMOKE_TIMEOUT` (по умолчанию 90 с на проверку).

## Изолированный прогон на Linux

Обычный сценарий — отключить внешний интернет на Docker-хосте и воспользоваться инструкцией `docker load` / `up --no-build --pull never`. Если обрывать связь на всём хосте нельзя, можно изолировать только контейнеры. Из каталога bundle:

```bash
sha256sum -c images.tar.sha256
docker load -i images.tar
export COMPOSE_PROJECT_NAME=postgres-auditor-verified DEMO_ISOLATED=1
docker compose -f compose.demo.yml -f demo/compose.isolated.yml up -d --no-build --pull never
docker network inspect "${COMPOSE_PROJECT_NAME}_default" --format '{{.Internal}}'
```

На проверенном Docker Engine связки `ports` не активны на `internal`-сети. На **самом Linux Docker-хосте** запустите для каждого сервиса отдельный loopback-прокси (например, в отдельных терминалах, без `sudo`). Этот пример предполагает расположение `systemd-socket-proxyd` в `/usr/lib/systemd/`; используйте путь из вашей системы:

```bash
# service/loopback_port/container_port: auditor/18080/8080, grafana/13000/3000,
# loki/13100/3100, postgres/15432/5432 (PostgreSQL нужен для тестов SDK с хоста).
service=auditor; loopback_port=18080; container_port=8080
ip=$(docker inspect "${COMPOSE_PROJECT_NAME}-${service}-1" \
  --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
systemd-socket-activate -l "127.0.0.1:$loopback_port" \
  /usr/lib/systemd/systemd-socket-proxyd "$ip:$container_port"
```

Далее `bash demo/smoke.sh --full`. При пересоздании контейнера его IP может измениться — обновите прокси; после прогона остановите локальные прокси. На Docker Desktop прямой доступ к внутреннему мосту из хоста обычно отсутствует; используйте обычный офлайн-сценарий.
