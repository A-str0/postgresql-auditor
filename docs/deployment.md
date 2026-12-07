# Развёртывание PostgreSQL Auditor

Auditor поставляется как самостоятельный образ; `compose.demo.yml` нужен только для синтетического стенда. Приложение не исполняет SQL из Loki, не меняет объекты или сеансы PostgreSQL и не требует прав записи. Веб-интерфейс **не имеет своей аутентификации**: публикуйте его только на loopback доверенной администраторской машины. Не предоставляйте непривилегированным пользователям доступ к этому порту или сети контейнера.

## Отдельный запуск

Соберите образ (`docker build -t postgres-auditor:1.0.0 .`) или загрузите заранее подготовленный (`docker load -i images.tar`). Создайте отдельную роль без `SUPERUSER`, прав владения и прав записи. Администратор PostgreSQL, вне Auditor, может выдать роль статистики и право подключения к нужной БД:

```sql
CREATE ROLE auditor_observer LOGIN;
-- Пароль задайте через \password auditor_observer в доверенном сеансе psql.
GRANT CONNECT ON DATABASE target_db TO auditor_observer;
GRANT pg_read_all_stats TO auditor_observer;
ALTER ROLE auditor_observer SET default_transaction_read_only = on;
```

`pg_read_all_stats` позволяет видеть поля статистики других сеансов; выдавайте его только наблюдателю, которому нужны эти сведения. Без него Auditor отмечает ограниченное покрытие. Не выдавайте `pg_read_all_data`, `pg_write_all_data`, `pg_monitor` или права на прикладные таблицы для работы приложения. Учитывайте уже выданные права `PUBLIC` и групповых ролей. Клиент также устанавливает `default_transaction_read_only=on` и выполняет только фиксированные запросы чтения.

Пример для внешних источников с доверенным TLS у PostgreSQL. Замените имена целевыми; имена источников должны разрешаться **в контейнере** и совпадать с сертификатами. Файл `observer.password` подготовьте из менеджера секретов, вне исходников; он должен быть доступен только оператору и UID `1654` контейнера (например, через ACL), а не всем пользователям машины.

```bash
docker volume create auditor-data
docker run -d --name auditor --restart unless-stopped \
  -p 127.0.0.1:18080:8080 \
  --mount type=volume,src=auditor-data,dst=/data \
  --mount "type=bind,src=$PWD/observer.password,dst=/run/secrets/observer_password,readonly" \
  -e Auditor__Postgres__Host=pg.example.internal \
  -e Auditor__Postgres__Port=5432 \
  -e Auditor__Postgres__Database=target_db \
  -e Auditor__Postgres__User=auditor_observer \
  -e Auditor__Postgres__PasswordFile=/run/secrets/observer_password \
  -e Auditor__Loki__Url=https://loki.example.internal \
  -e Auditor__Loki__Source=target-cluster \
  -e Auditor__Loki__PostgresHost=pg.example.internal \
  -e Auditor__Loki__PostgresPort=5432 \
  -e Auditor__TrustedAddresses='192.0.2.12,2001:db8::12' \
  postgres-auditor:1.0.0
curl --fail --silent --show-error http://127.0.0.1:18080/health/sources
```

Проверьте оба поля `status`, а не только HTTP 200. На странице «Покрытие» видны последняя успешная выборка, текущее состояние и известные ограничения. Сразу после запуска возможны начальные состояния до первого чтения. Если PostgreSQL не задан в конфигурации, используйте `/Settings`; проверенный профиль активируется только на время работы процесса. После перезапуска загружается профиль из конфигурации (если задан). Пароль из формы не сохраняется и не отражается в ответе; содержимое файла не нужно вставлять в переменные окружения или аргументы команды.

`Auditor__Postgres__SslMode` по умолчанию `VerifyFull`; добавьте доверенный корпоративный CA в доверенное хранилище контейнера при необходимости. `Disable` в Compose применяется только внутри синтетического стенда. Параметр `Auditor__TrustedAddresses` — точные IPv4/IPv6 через запятую, без подсетей. Пустое или некорректное значение выключает правило адресов; это видно на странице «Предупреждения».

## История и хранение

- Настройте PostgreSQL **18** с pgAudit **18.x**: `shared_preload_libraries=pgaudit`, `CREATE EXTENSION pgaudit` в наблюдаемой БД, `jsonlog`, сборщик журналов, `log_connections=receipt,authentication,authorization`, `log_disconnections=on`, `pgaudit.log=ddl,role,write`, `pgaudit.log_parameter=off` и `lc_messages=C`. `pgaudit.log_relation=on` добавляет объект к аудиту DML, но увеличивает объём. Не включайте полный `log_statement` параллельно. Эти изменения выполняет администратор источника, не Auditor.
- Используйте отдельную метку `source` на **кластер** и фиксированную `job=postgres-audit`. Alloy читает JSON-файлы только на чтение. Примеры — [`demo/alloy/config.alloy`](../demo/alloy/config.alloy), [`demo/loki/config.yml`](../demo/loki/config.yml), [`demo/grafana/provisioning/datasources/loki.yml`](../demo/grafana/provisioning/datasources/loki.yml). Один настроенный поток Loki связывается с точным хостом/портом, затем записи фильтруются по БД; для другого хоста/порта история не подставляется. После замены кластера за тем же адресом назначьте новый `source`.
- Клиент Loki использует обычный HTTP(S) API, не принимает URL с логином/паролем и не настраивает токены либо multi-tenant заголовки. Предоставьте доверенный приватный endpoint; при необходимости организуйте аутентификацию/выбор tenant на отдельном доверенном прокси. Grafana может читать Loki самостоятельно и не зависит от работы Auditor.
- Сырые журналы PostgreSQL и Loki могут содержать текст запросов и литералы даже без журналирования параметров. Ограничьте доступ и хранение; для демо Loki настроен на 48 ч (удаление compactor асинхронно), файловая очистка `.json` и `.log` выполняется каждый час для файлов старше 48 ч. Не переносите синтетические пароли и настройки доступа стенда в эксплуатацию.
- Нормализованная история, предупреждения и позиции чтения находятся в отдельном томе `/data`; `Auditor__StorePath` по умолчанию в образе — `/data/auditor.db`. Первый запуск запрашивает последние пять минут; дальше окна до одной минуты с 30-секундным перекрытием. Заполненные окна делятся, при превышении бюджета позиция не сдвигается. Есть пределы: старая запись может исчезнуть по политике Loki, а поздняя доставка за пределами перекрытия или разрыв в журнале не обнаруживаются гарантированно. Окно без записей и отказ источника — разные состояния.
- Автоудаление нормализованной SQLite-истории не предусмотрено. Следите за размером тома. Для резервной копии остановите Auditor и скопируйте БД и сохранившиеся `-wal`/`-shm` вместе либо используйте SQLite online backup. Для намеренно пустой истории создайте новый том; это сбросит позиции чтения. Последний успешный снимок сессий/прав хранится только в памяти.

## Полный синтетический стенд

```bash
docker compose -f compose.demo.yml up -d --build
bash demo/smoke.sh
bash demo/smoke.sh --full    # Изменяет только одноразовые синтетические объекты; прерывает сервисы стенда.
```

Адреса на Docker-хосте: Auditor `127.0.0.1:18080`, Grafana `127.0.0.1:13000` (`admin` / `demo-grafana`), Loki `127.0.0.1:13100`, PostgreSQL `127.0.0.1:15432`. Секреты и логины в `demo/postgres` — публичные реквизиты **только для демо**. Docker Compose, Bash, curl и Python 3 нужны для проверки. Интеграционная проверка на `127.0.0.1:15432` ожидает именно синтетические объекты `demo`, `fixture` и роли из `demo/postgres/init.sql`. Запускайте её только против стенда: `AUDITOR_TEST_DEMO=1 dotnet test tests/Auditor.Tests` из SDK 10; иначе этот тест пропускается.

| Образ | Версия |
| --- | --- |
| Auditor | `postgres-auditor:1.0.0`, SDK `10.0.404`, ASP.NET Core runtime `10.0.14` |
| PostgreSQL для стенда | `postgres-auditor-demo-db:18.3` на основе `postgres:18.3-trixie`, фактический сервер `18.7`, пакеты сервера/JIT `18.7-1.pgdg13+5`, pgAudit `18.1-1.pgdg13+1` |
| Alloy | `grafana/alloy:v1.16.1` |
| Loki | `grafana/loki:3.7.0` |
| Grafana | `grafana/grafana:13.0.1` |

После первой сборки сохраните образы, пока они доступны. Сохранённый `image-ids.txt` фиксирует точные ID и архитектуру сборки; копируйте bundle на хост той же архитектуры. Повторная онлайн-сборка зависит от наличия закреплённых пакетов в репозиториях, поэтому для офлайн-запуска используйте именно архив, не сборку.

```bash
# Подготовка: после docker compose ... up -d --build
bash demo/export-offline.sh "$PWD/auditor-offline"

# На офлайн-хосте:
cd auditor-offline
sha256sum -c images.tar.sha256
docker load -i images.tar
docker compose -f compose.demo.yml up -d --no-build --pull never
bash demo/smoke.sh --full
```

На Linux для принудительной изоляции контейнеров, не отключая интернет на всём хосте, можно добавить `-f demo/compose.isolated.yml` и задать `DEMO_ISOLATED=1` для smoke. Docker Engine не публикует порты с `internal: true` на проверенном хосте. Такой запуск требует локального перенаправления loopback-портов к IP контейнеров (см. [испытания](defense.md)). Для обычного офлайн-хоста этот дополнительный Compose-файл не требуется: хост может быть физически отключён от сети, loopback работает.

Остановка обычного стенда: `docker compose -f compose.demo.yml down`. Добавляйте `-v` только для осознанного удаления всех синтетических томов. Без `-v` SQLite и PostgreSQL остаются для следующего запуска. Перед повторным `--full` очистка тестовой схемы не нужна: каждый прогон создаёт уникальные имена.
