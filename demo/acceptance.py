#!/usr/bin/env python3
"""Run the complete acceptance suite against an already started, disposable demo."""
import hashlib
import html
import http.cookiejar
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, ProxyHandler, urlopen

COMPOSE = ["docker", "compose", "-f", "compose.demo.yml"]
if os.getenv("DEMO_ISOLATED") == "1":
    COMPOSE += ["-f", "demo/compose.isolated.yml"]
WEB = "http://127.0.0.1:" + os.getenv("DEMO_AUDITOR_PORT", "18080")
HTTP = build_opener(ProxyHandler({}), HTTPCookieProcessor(http.cookiejar.CookieJar()))
TIMEOUT = int(os.getenv("SMOKE_TIMEOUT", "90"))
RUN = str(time.time_ns())
SCHEMA = f"accept_{RUN}"
FORM_SECRET = f"wrong_demo_profile_{RUN}"
SQL_ONLY = f"literal_privacy_marker_{RUN}"
PANEL_USER = os.getenv("DEMO_PANEL_USER", "admin")
PANEL_PASSWORD = (Path(__file__).resolve().parent / "panel-password.txt").read_text().strip()


def compose(*args, env=None, check=True):
    return subprocess.run(COMPOSE + list(args), env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check, timeout=40)


def psql(statement, database="demo"):
    return compose("exec", "-T", "postgres", "psql", "-XAt", "-v", "ON_ERROR_STOP=1",
                   "-U", "demo_admin", "-d", database, "-c", statement).stdout.strip()


def web(path, fields=None):
    with HTTP.open(WEB + path, None if fields is None else urlencode(fields).encode(), timeout=8) as response:
        return response.read().decode()


def wait_for(label, condition):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if result := condition():
                return result
        except (URLError, TimeoutError, ConnectionResetError):
            pass
        time.sleep(1)
    raise AssertionError(f"Timed out: {label}")


def panel_login():
    anonymous = urlopen(WEB + "/", timeout=8).read().decode()
    assert "Вход" in html.unescape(anonymous), "panel is not protected by a login page"
    form = web("/Login")
    token = html.unescape(re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', form).group(1))
    rejected = html.unescape(web("/Login", dict(Login=PANEL_USER, password="wrong_" + RUN,
                                  __RequestVerificationToken=token)))
    assert "неверный логин или пароль" in rejected, "wrong panel password accepted"
    token = html.unescape(re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', rejected).group(1))
    web("/Login", dict(Login=PANEL_USER, password=PANEL_PASSWORD, __RequestVerificationToken=token))
    assert "<h1>Обзор</h1>" in html.unescape(web("/")), "panel login did not grant access"
    print(f"PASS panel login: anonymous redirected, wrong password rejected, {PANEL_USER} authenticated", flush=True)


def health(pg, loki, statistics=None):
    data = json.loads(web("/health/sources"))
    coverage = data.get("postgresCoverage") or {}
    return (data["postgres"]["status"] == pg and data["loki"]["status"] == loki and
            (statistics is None or coverage.get("fullStatistics") == statistics))


def blocked_loki_read():
    data = json.loads(web("/health/sources"))
    loki = data["loki"]
    # A stopped endpoint can fail immediately or time out. Other incomplete reads do not prove this outage.
    reasons = {"unavailable": "чтение не удалось", "incomplete": "исчерпан лимит времени чтения"}
    if (data["postgres"]["status"] == "available" and (data.get("postgresCoverage") or {}).get("fullStatistics")
            and loki["lastSuccess"] and (reason := reasons.get(loki["status"]))
            and re.match(rf"^интервал Loki \[\d+, \d+\) нс: {reason}, позиция чтения не изменена",
                         loki["detail"] or "")):
        return loki
    return None


def history_cursor(page):
    match = re.search(r"Позиция чтения Loki: (\d{4}-\d\d-\d\dT[\d:.]+\+00:00)", html.unescape(page))
    assert match, "History analytics did not expose the last successful Loki cursor"
    return match[1]


def activate(database="demo", role="demo_observer", password="demo-observer", host="postgres"):
    match = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', web("/Settings"))
    assert match, "Razor antiforgery token absent"
    return html.unescape(web("/Settings", dict(Host=host, Port=5432, Database=database, UserName=role,
                                              password=password, __RequestVerificationToken=html.unescape(match[1]))))


def verify_rules_management():
    """The /Rules pages manage versioned declarative rules stored in SQLite."""
    page = html.unescape(web("/Rules"))
    for code in ("unknown-address", "drop-or-truncate", "role-or-privilege-change", "wide-update", "wide-delete"):
        assert code in page, f"template rule {code} missing from the list"

    def edit_post(rule_id, version, entries):
        form = html.unescape(web(f"/Rules/Edit?id={rule_id}"))
        token = html.unescape(re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', form).group(1))
        fields = [("action", "save"), ("id", rule_id), ("version", str(version)),
                  ("name", "DROP/TRUNCATE"), ("description", ""), ("severity", "high"),
                  ("mode", "or"), ("checkPeriod", "24h")]
        return html.unescape(web("/Rules/Edit", fields + entries + [("__RequestVerificationToken", token)]))

    conditions = [("field[0]", "ClassificationAction"), ("op[0]", "HasLabel"), ("value[0]", "Drop"),
                  ("field[1]", "ClassificationAction"), ("op[1]", "HasLabel"), ("value[1]", "Truncate"),
                  ("field[2]", "Command"), ("op[2]", "InList"), ("value[2]", "TRUNCATE TABLE, DROP TABLE")]

    disabled = edit_post("drop-or-truncate", 1, [("active", "false")] + conditions)
    assert "некорректн" not in disabled, f"valid edit rejected: {disabled[:400]}"
    marker = f"probe_{RUN}"
    psql(f"CREATE TABLE {marker} (id integer)")
    psql(f"DROP TABLE {marker}")
    wait_for("disabled drop stored as event", lambda: marker in html.unescape(web("/History")))
    warnings_page = html.unescape(web("/Warnings?" + urlencode(dict(q=marker, period="1h"))))
    assert not object_row(warnings_page, marker), "disabled rule still flagged"

    enabled = edit_post("drop-or-truncate", 2, [("active", "true")] + conditions)
    assert "некорректн" not in enabled, f"re-enable rejected: {enabled[:400]}"
    psql(f"CREATE TABLE {marker}_again (id integer)")
    psql(f"DROP TABLE {marker}_again")
    wait_for("re-enabled drop rule flags again",
             lambda: object_row(html.unescape(web("/Warnings?" + urlencode(dict(q=marker, period="1h")))), marker + "_again"))

    form = html.unescape(web("/Rules/Edit"))
    token = html.unescape(re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', form).group(1))
    invalid = html.unescape(web("/Rules/Edit", [
        ("action", "save"), ("id", ""), ("version", "0"), ("name", "Проверка"), ("description", ""),
        ("severity", "low"), ("active", "false"), ("mode", "and"), ("checkPeriod", "24h"),
        ("field[0]", "ClientIp"), ("op[0]", "InCidr"), ("value[0]", "192.0.2.1/99"),
        ("__RequestVerificationToken", token)]))
    assert "некорректный CIDR" in invalid

    created = html.unescape(web("/Rules/Edit", [
        ("action", "save"), ("id", ""), ("version", "0"), ("name", "Зонд правил"), ("description", ""),
        ("severity", "low"), ("active", "false"), ("mode", "and"), ("checkPeriod", "24h"),
        ("field[0]", "AffectedRows"), ("op[0]", "Greater"), ("value[0]", "500"),
        ("__RequestVerificationToken", token)]))
    assert "некорректн" not in created, f"custom rule rejected: {created[:400]}"
    assert "Зонд правил" in html.unescape(web("/Rules"))

    check = html.unescape(web("/Rules/Edit", [
        ("action", "check"), ("id", ""), ("version", "0"), ("name", "Зонд правил"), ("description", ""),
        ("severity", "low"), ("active", "false"), ("mode", "and"), ("checkPeriod", "24h"),
        ("field[0]", "AffectedRows"), ("op[0]", "Greater"), ("value[0]", "500"),
        ("__RequestVerificationToken", token)]))
    assert "Проверка на истории" in check and re.search(r"проверено \d+", check), check[:400]
    assert "не определено" in check
    print("PASS rules pages: templates editable and versioned, invalid drafts rejected, history check reports counts", flush=True)


def fixture_dump():
    parts = [compose("exec", "-T", "postgres", *command).stdout for command in (
        ("pg_dump", "-U", "demo_admin", "-d", "demo", "--schema=fixture"),
        ("pg_dumpall", "-U", "demo_admin", "--globals-only", "--no-role-passwords"),
    )]
    parts.append(psql("SELECT name,setting,source FROM pg_settings WHERE name LIKE 'log_%' OR "
                      "name LIKE 'pgaudit.%' OR name IN ('track_activities','shared_preload_libraries') ORDER BY name"))
    parts.append(psql("SELECT datname, datacl FROM pg_database ORDER BY datname"))
    return hashlib.sha256("\n".join(re.sub(r"^\\(?:un)?restrict .*\n", "", p, flags=re.M) for p in parts).encode()).hexdigest()


def object_row(page, identifier):
    return next((row for row in re.findall(r"<tr>.*?</tr>", page, re.S) if identifier in row), "")


def href(page, rel=None, label=None):
    tag = next((tag for tag in re.findall(r"<a\s[^>]+>[^<]*", page)
                if (rel is None or f'rel="{rel}"' in tag) and (label is None or f">{label}" in html.unescape(tag))), "")
    return html.unescape(match[1]) if (match := re.search(r'href="([^"]+)"', tag)) else None


def verify_authentication_rejection():
    rejected = compose("exec", "-T", "-e", "PGPASSWORD=wrong-demo-only", "postgres", "psql", "-Xw", "-h", "127.0.0.1",
                       "-U", SCHEMA, "-d", "demo", "-c", "SELECT 1", check=False)
    assert rejected.returncode != 0 and "password authentication failed" in rejected.stderr


def verify_pagination():
    psql(f"CREATE TABLE {SCHEMA}.paged (id integer); INSERT INTO {SCHEMA}.paged VALUES (1)")
    psql(";".join(f"UPDATE {SCHEMA}.paged SET id={row}" for row in range(60)))
    def two_pages(route):
        first = web(route)
        next_page = href(first, label="дальше")
        if not next_page:
            return False
        second = web(next_page)
        prev_page = href(second, label="назад")
        first_ids, second_ids = (re.findall(r'/History\?id=([0-9A-F]{64})', page) for page in (first, second))
        return (next_page and prev_page and len(first_ids) == 50 and second_ids
                and not set(first_ids) & set(second_ids)
                and re.findall(r'/History\?id=([0-9A-F]{64})', web(prev_page)) == first_ids
                and (first + second).count(SCHEMA + ".paged") >= 60)

    def filtered_warnings():
        first = web("/Warnings?" + urlencode(dict(q=SCHEMA + ".paged", rule="wide-update", period="1h")))
        next_page = href(first, label="дальше")
        if not next_page:
            return False
        second = web(next_page)
        second_event = href(second, label="Открыть событие")
        if not second_event:
            return False
        detail = web(second_event)
        back = href(detail, label="К результатам поиска")
        first_ids, second_ids = (re.findall(r'href="/History\?(?:[^"]*?&amp;)?id=([0-9A-F]{64})', page)
                                 for page in (first, second))
        return (len(first_ids) == 50 and len(second_ids) == 10 and not set(first_ids) & set(second_ids)
                and "Причина предупреждения" in detail and SCHEMA + ".paged" in detail
                and back and parse_qs(urlsplit(back).query) == parse_qs(urlsplit(next_page).query)
                and second_event == href(web(back), label="Открыть событие"))

    wait_for("History exposes two distinct pages", lambda: two_pages("/History"))
    wait_for("filtered warnings preserve second-page return state", filtered_warnings)
    print("PASS History and flat warning search expose distinct pages and working back links", flush=True)


def sqlite_evidence(directory):
    file = Path(directory) / "auditor.db"
    compose("cp", "auditor:/data/auditor.db", str(file))
    for suffix in ("-wal", "-shm"):
        extra = file.with_name(file.name + suffix)
        extra.unlink(missing_ok=True)
        compose("cp", "auditor:/data/auditor.db" + suffix, str(extra), check=False)
    for stored in Path(directory).glob("auditor.db*"):
        assert not any(secret.encode() in stored.read_bytes() for secret in (FORM_SECRET, SQL_ONLY)), stored.name
    with sqlite3.connect(file) as database:
        rows = database.execute("""
            SELECT e.id, e.object_name, e.command, w.rule, w.reason
            FROM events e LEFT JOIN warnings w ON w.event_id=e.id
            WHERE e.object_name LIKE ? ORDER BY e.id, w.rule
            """, (SCHEMA + ".%",)).fetchall()
        assert database.execute("PRAGMA quick_check").fetchone() == ("ok",)
    return rows


def main():
    wait_for("initial coverage", lambda: health("available", "available", True))
    wait_for("observed log_statement", lambda: (json.loads(web("/health/sources")).get("postgresCoverage") or {})
            .get("logStatementObserved") == "mod")
    panel_login()
    before = fixture_dump()
    session = subprocess.Popen(COMPOSE + ["exec", "-T", "-e", "PGPASSWORD=demo-limited", "-e", "PGAPPNAME=" + SCHEMA,
                               "postgres", "psql", "-Xw", "-h", "postgres", "-U", "demo_limited", "-d", "demo", "-c", "SELECT pg_sleep(45)"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        pid = wait_for("active synthetic session", lambda: psql(
            f"SELECT pid FROM pg_stat_activity WHERE usename='demo_limited' AND application_name='{SCHEMA}'"))
        session_link = wait_for("active session has a matching historical connection", lambda: href(
            object_row(web("/Sessions?scope=database&activity=active"), f'>{pid}</td>')))
        wait_for("overview shows the live session count", lambda: re.search(
            r'<div class="card-value">[1-9]\d*</div><div class="card-label">Сеансы сейчас</div>', html.unescape(web("/"))))
        linked = html.unescape(web(session_link))
        rows = re.findall(r"<tr>.*?</tr>", linked, re.S)[1:]
        assert len(rows) == 1 and "Подключение" in rows[0] and "demo_limited" in rows[0]
        assert "demo_observer" not in rows[0] and session_link.startswith("/History?session=")
        assert f">{SCHEMA}</td>" in rows[0], "application_name absent from normalized session history"
        event_link = href(rows[0])
        assert event_link and re.fullmatch(r"/History\?id=[0-9A-F]{64}", event_link)
        event = html.unescape(web(event_link))
        assert ">Права роли demo_limited</a>" in event, "Missing current catalog link"
        assert re.search(r'href="/Privileges\?role=\d+"', event), "Missing current catalog link"
        for route in ("/", "/Sessions", "/Privileges", "/History", "/Warnings", "/WarningTrend", "/DdlRanking", "/Settings"):
            web(route)
        assert pid == psql(f"SELECT pid FROM pg_stat_activity WHERE pid={int(pid)}"), "Observer terminated fixture session"
        assert fixture_dump() == before, "Observer altered schema, data, roles, ACL or settings"
        print(f"PASS active session PID {pid} and read-only observation fingerprint {before}", flush=True)
        session.communicate(timeout=50)
        assert session.returncode == 0
    finally:
        if session.poll() is None:
            session.terminate()
            session.communicate(timeout=5)

    assert "заполните все поля" in activate(host=""), "Blank host was not rejected"
    rejected = activate(role="demo_limited", password=FORM_SECRET)
    assert "неверная роль или пароль" in rejected and FORM_SECRET not in rejected
    assert "(роль demo_observer)" in html.unescape(web("/"))
    assert "SUPERUSER" in activate(role="demo_admin", password="demo-admin")
    activate(role="demo_limited", password="demo-limited")
    wait_for("limited profile", lambda: health("available", "available", False))
    assert "расширенная статистика недоступна" in html.unescape(web("/Sessions"))
    activate()
    wait_for("original profile restored", lambda: health("available", "available", True))
    def limited_session_history():
        rows = re.findall(r"<tr>.*?</tr>", html.unescape(web("/History?routine=true")), re.S)
        return all(any(label in row and "demo_limited" in row for row in rows)
                   for label in ("Подключение", "Завершение сеанса", "Ошибка входа"))
    wait_for("connection, disconnect and invalid login history", limited_session_history)
    wait_for("disconnection belongs to the previously active session", lambda: "Завершение сеанса" in html.unescape(web(session_link)))
    wait_for("configured address warning", lambda: re.search(
        r'href="/History\?[^"]*id=[0-9A-F]{64}&amp;warning=unknown-address', web("/Warnings?rule=unknown-address")))
    print("PASS invalid/empty/superuser form rejected; limited/full profile and connection history; address rule", flush=True)

    privileges = html.unescape(web("/Privileges"))
    assert "SUPERUSER: demo_admin" in privileges and "fixture.sample" in privileges
    sensitive = html.unescape(web("/Privileges?schema=fixture&table=sample"))
    assert "SUPERUSER: demo_admin" in sensitive and "fixture.sample" in sensitive
    assert "SELECT: напрямую" in object_row(sensitive, ">demo_direct</a>")
    nested_access = object_row(sensitive, ">demo_nested</a>")
    assert "SELECT: наследование через demo_parent" in nested_access
    assert "REFERENCES: PUBLIC" in nested_access
    print("PASS application label, current role link and operator-selected sensitive table ACL provenance", flush=True)

    psql(f"CREATE SCHEMA {SCHEMA}; CREATE TABLE {SCHEMA}.evidence (id integer, note text); "
         f"INSERT INTO {SCHEMA}.evidence VALUES (1,'synthetic'); "
         f"CREATE TABLE {SCHEMA}.discard (id integer);")
    role = psql("SELECT oid FROM pg_roles WHERE rolname='demo_direct'")
    privilege_page = f"/Privileges?role={role}"
    psql(f"GRANT SELECT ON {SCHEMA}.evidence TO demo_direct")
    wait_for("GRANT in snapshot", lambda: "SELECT: " in object_row(web(privilege_page), SCHEMA + ".evidence"))
    assert psql(f"SELECT has_table_privilege('demo_direct','{SCHEMA}.evidence','SELECT')") == "t"
    psql(f"REVOKE SELECT ON {SCHEMA}.evidence FROM demo_direct")
    wait_for("REVOKE in snapshot", lambda: (row := object_row(web(privilege_page), SCHEMA + ".evidence")) and
             "SELECT: " not in row)
    assert psql(f"SELECT has_table_privilege('demo_direct','{SCHEMA}.evidence','SELECT')") == "f"
    wait_for("GRANT and REVOKE in history", lambda: "<td>GRANT</td>" in web("/History") and "<td>REVOKE</td>" in web("/History"))
    assert "role-or-privilege-change" in web("/Warnings")
    print("PASS GRANT/REVOKE snapshot and history agree with native PostgreSQL check", flush=True)

    psql(f"UPDATE {SCHEMA}.evidence SET note='{SQL_ONLY} DROP TABLE WHERE' WHERE id=1 /* TRUNCATE */")
    psql(f"UPDATE {SCHEMA}.evidence SET note='synthetic' /* WHERE id=1 */")
    psql(f"DROP TABLE {SCHEMA}.discard")
    warning_search = "/Warnings?" + urlencode(dict(q=SCHEMA + ".evidence", rule="wide-update", period="1h"))
    warning_route = wait_for("known wide-update warning", lambda: href(web(warning_search), label="Открыть событие"))
    wait_for("DROP warning", lambda: "drop-or-truncate" in web("/Warnings?" + urlencode(dict(q=SCHEMA + ".discard"))))
    warning_detail = web(warning_route)
    assert all(text in warning_detail for text in ("Причина предупреждения", "Запись аудита", SCHEMA + ".evidence", "wide-update"))
    assert SQL_ONLY not in warning_detail

    overview = web("/")
    nav = overview.split("<nav", 1)[1].split("</nav", 1)[0]
    assert re.findall(r'<a href="([^"]+)"[^>]*>', nav) == ["/", "/Warnings", "/WarningTrend", "/DdlRanking",
                                                            "/Sessions", "/Privileges", "/History", "/Rules", "/Settings"]
    assert SQL_ONLY not in overview
    assert "wide-update" in overview, "recent warnings missing from overview"
    # Auditor's own overview replaces the removed external dashboard: metric cards for the selected
    # period, a per-interval table, a live session count, the observed source logging settings and
    # internal warning links.
    overview_text = html.unescape(overview)
    for label in ("Успешные подключения", "Завершения сеансов", "Ошибки входа",
                  "Записи pgAudit", "SQL-события с предупреждениями"):
        assert f'<div class="card-label">{label}</div>' in overview_text, f"overview counter {label} missing"
    assert re.search(r'<div class="card-value">[1-9]\d*</div><div class="card-label">Успешные подключения</div>', overview_text), \
        "overview connection counter is zero on a warmed-up stand"
    assert re.search(r'card-note">снимок \d\d\.\d\d \d\d:\d\d:\d\d</div>', overview_text)
    assert "log_statement=mod" in overview_text
    assert "<h2>События за период</h2>" in overview and "<th>Интервал (UTC)</th>" in overview
    assert re.search(r'\d\d\.\d\d \d\d:\d\d – \d\d\.\d\d \d\d:\d\d', overview_text), \
        "exact UTC window bounds missing"
    assert "<h2>Топ DDL/WRITE</h2>" in overview_text
    assert re.search(r'href="/History\?[^"]*class=ddl-dml', overview_text), "DDL ranking link missing"
    assert "Последние предупреждения" in overview_text
    overview_warning = re.search(r'href="(/History\?id=[0-9A-F]{64}&warning=[^"]+)"', overview_text)
    assert overview_warning, "overview recent warnings do not link into the saved event"
    overview_detail = web(overview_warning[1])
    assert "Причина предупреждения" in html.unescape(overview_detail) and SQL_ONLY not in overview_detail
    trend = web("/WarningTrend?range=6h")
    assert re.search(r'Предупреждений за период: [1-9]\d*', trend)
    assert "<th>Интервал (UTC)</th>" in trend
    assert "<h2>Значения по интервалам</h2>" in trend and "<td>Всего</td>" in trend
    assert "<h2>Сводка по правилам</h2>" in trend and "Срабатываний за период" in trend
    ranking = web("/DdlRanking?range=6h")
    admin = object_row(ranking, '>demo_admin</td>')
    admin_counts = [int(count) for count in re.findall(r'>(\d+)</a>', admin)]
    assert len(admin_counts) == 3 and admin_counts[0] >= 4 and admin_counts[1] >= 3
    assert admin_counts[2] == sum(admin_counts[:2])
    ddl_route = href(admin)
    filters = parse_qs(urlsplit(ddl_route).query)
    assert filters["role"] == ["demo_admin"] and filters["class"] == ["DDL"]
    assert int(filters["endNs"][0]) - int(filters["startNs"][0]) == 6 * 3600 * 10**9
    ddl_history = web(ddl_route)
    ddl_rows = re.findall(r"<tr>.*?</tr>", ddl_history, re.S)[1:]
    assert len(ddl_rows) == admin_counts[0] and all(
        "<td>DDL</td>" in row and "<td>demo_admin</td>" in row for row in ddl_rows)
    print("PASS overview and source states, separate SQL trend and DDL ranking linked to matching history", flush=True)
    filtered = re.findall(r"<tr>.*?</tr>", html.unescape(web("/History?kind=3")), re.S)[1:]
    assert filtered and all("Ошибка входа" in row for row in filtered)
    activate(database="demo_other")
    wait_for("second database", lambda: health("available", "available", True) and "база: demo_other" in web("/History"))
    assert SCHEMA not in web("/History") and SCHEMA not in web("/Warnings") and SCHEMA not in web("/Privileges")
    assert "fixture.sample" not in web("/Privileges")
    assert "сохранённых записей нет" in html.unescape(web(session_link))
    out_of_scope = web(warning_route)
    assert "предупреждение недоступно" in out_of_scope
    activate()
    wait_for("restored database", lambda: health("available", "available", True) and SCHEMA in web("/Warnings"))
    print("PASS second database cannot see first database's snapshot, history or warnings", flush=True)

    trend_route = "/WarningTrend?range=6h"
    cursor_before_stop = history_cursor(web(trend_route))
    history_marker = SCHEMA + ".evidence"
    history_route = href(object_row(web("/History"), history_marker))
    assert history_route and history_route.startswith("/History?id="), "No known history event before stopping Loki"
    compose("stop", "loki")
    try:
        blocked = wait_for("Loki unavailable or read timed out while PostgreSQL is available", blocked_loki_read)
        outage_history = html.unescape(web(history_route))
        assert "события из базы" in outage_history and object_row(outage_history, history_marker)
        assert re.search(r'Loki: (недоступен|чтение неполное)', html.unescape(web("/")))
        outage_trend = html.unescape(web(trend_route))
        assert "данные из базы" in outage_trend
        assert "интервал Loki" in outage_trend and "Предупреждений за период:" in outage_trend
        outage_warnings = web(warning_search)
        assert "предупреждения из базы" in outage_warnings and SCHEMA + ".evidence" in outage_warnings
        cursor_blocked = history_cursor(outage_trend)
        # A final successful poll can commit between the pre-stop request and the actual stop.
        assert cursor_blocked >= cursor_before_stop
        psql(f"CREATE TABLE {SCHEMA}.backlog (id integer)")
        assert SCHEMA + ".backlog" not in web("/History")
        assert history_cursor(web(trend_route)) == cursor_blocked
        still_blocked = blocked_loki_read()
        assert still_blocked and still_blocked["lastSuccess"] == blocked["lastSuccess"]
    finally:
        compose("start", "loki")
    wait_for("recovery, cursor advance and backlog", lambda: health("available", "available", True)
             and SCHEMA + ".backlog" in web("/History")
             and history_cursor(web(trend_route)) > cursor_blocked)
    print("PASS independent Loki outage and catch-up of a fixture created during outage", flush=True)

    compose("stop", "postgres")
    wait_for("stale PostgreSQL with Loki available", lambda: health("unavailable", "available", True))
    assert "снимок устарел" in html.unescape(web("/Privileges"))
    postgres_down = html.unescape(web("/"))
    assert "PostgreSQL: недоступен" in postgres_down
    assert "PostgreSQL недоступен, показан последний снимок" in postgres_down
    compose("start", "postgres")
    wait_for("PostgreSQL recovered", lambda: health("available", "available", True))
    print("PASS PostgreSQL outage keeps prior snapshot visibly stale while Loki remains available", flush=True)

    activate(role="demo_limited", password="demo-limited")
    wait_for("temporary profile active before restart", lambda: health("available", "available", False))
    with tempfile.TemporaryDirectory() as work:
        compose("stop", "auditor")
        records = sqlite_evidence(work)
        target = [rule for _, obj, cmd, rule, _ in records if obj == SCHEMA + ".evidence" and cmd == "UPDATE"]
        assert len(target) == 2 and set(target) == {None, "wide-update"}, target
        assert sum(rule == "drop-or-truncate" for _, _, _, rule, _ in records) == 1
        assert any(obj == SCHEMA + ".backlog" for _, obj, _, _, _ in records)
        compose("start", "auditor")
        wait_for("Auditor restart restores unattended profile and persisted warnings", lambda: health("available", "available", True)
                 and "(роль demo_observer)" in html.unescape(web("/")) and SCHEMA in web("/Warnings"))
        compose("stop", "auditor")
        assert sqlite_evidence(work) == records, "Replayed overlap changed persisted event/warning rows"
        compose("start", "auditor")
    assert FORM_SECRET not in compose("logs", "--no-color", "auditor").stdout
    wait_for("Auditor ready after evidence capture", lambda: health("available", "available", True))
    print("PASS scoped UPDATE does not warn, wide UPDATE and DROP do; SQLite/log privacy and replay idempotence", flush=True)
    verify_authentication_rejection()
    verify_pagination()
    verify_rules_management()

    # Last check: the intentionally unsupported demo record leaves a persistent coverage gap.
    psql(f"DO $$ BEGIN RAISE LOG 'AUDIT: {SCHEMA} synthetic unsupported layout'; END $$")
    wait_for("Loki reports incomplete normalization", lambda: health("available", "incomplete", True)
             and "история читается не полностью" in html.unescape(web("/")))
    for route in (warning_search, warning_route, trend_route, "/DdlRanking?range=6h"):
        assert "история читается не полностью" in html.unescape(web(route))
    assert SCHEMA + ".evidence" in web(warning_route) and "Предупреждений за период:" in web(trend_route)
    print("PASS incomplete Loki history is visible without hiding retained details or SQL activity", flush=True)
    print(f"Full acceptance passed ({SCHEMA}); disposable objects kept for UI inspection.", flush=True)


if __name__ == "__main__":
    try:
        main()
    finally:
        compose("start", "postgres", "loki", "auditor", check=False)
