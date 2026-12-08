#!/usr/bin/env python3
"""Run the complete acceptance suite against an already started, disposable demo."""
from base64 import b64encode
from datetime import datetime, timezone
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
from urllib.request import build_opener, HTTPCookieProcessor, ProxyHandler, Request

COMPOSE = ["docker", "compose", "-f", "compose.demo.yml"]
if os.getenv("DEMO_ISOLATED") == "1":
    COMPOSE += ["-f", "demo/compose.isolated.yml"]
WEB = "http://127.0.0.1:" + os.getenv("DEMO_AUDITOR_PORT", "18080")
GRAFANA = "http://127.0.0.1:" + os.getenv("DEMO_GRAFANA_PORT", "13000")
HTTP = build_opener(ProxyHandler({}), HTTPCookieProcessor(http.cookiejar.CookieJar()))
TIMEOUT = int(os.getenv("SMOKE_TIMEOUT", "90"))
RUN = str(time.time_ns())
SCHEMA = f"accept_{RUN}"
FORM_SECRET = f"wrong_demo_profile_{RUN}"
SQL_ONLY = f"literal_privacy_marker_{RUN}"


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
            and re.match(rf"^Заблокирован интервал Loki \[\d+, \d+\) нс Unix: {reason}\. Позиция чтения не изменена\.",
                         loki["detail"] or "")):
        return loki
    return None


def history_cursor(page):
    match = re.search(r'Позиция чтения Loki: <time datetime="([^"]+)"', html.unescape(page))
    assert match, "History analytics did not expose the last successful Loki cursor"
    return match[1]


def activate(database="demo", role="demo_observer", password="demo-observer", host="postgres"):
    match = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', web("/Settings"))
    assert match, "Razor antiforgery token absent"
    return html.unescape(web("/Settings", dict(Host=host, Port=5432, Database=database, UserName=role,
                                              password=password, __RequestVerificationToken=html.unescape(match[1]))))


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


def grafana(path, data=None):
    headers = {"Authorization": "Basic " + b64encode(b"admin:demo-grafana").decode(), "Content-Type": "application/json"}
    with HTTP.open(Request(GRAFANA + path, None if data is None else json.dumps(data).encode(), headers), timeout=8) as response:
        return json.load(response)


def verify_dashboard():
    rejected = compose("exec", "-T", "-e", "PGPASSWORD=wrong-demo-only", "postgres", "psql", "-Xw", "-h", "127.0.0.1",
                       "-U", SCHEMA, "-d", "demo", "-c", "SELECT 1", check=False)
    assert rejected.returncode != 0 and "password authentication failed" in rejected.stderr
    dashboard = grafana("/api/dashboards/uid/postgres-audit-demo")
    assert dashboard["meta"]["provisioned"]
    panels = {panel["id"]: panel for panel in dashboard["dashboard"]["panels"]}
    assert set(panels) == {1, 2, 3, 10, 11, 12, 13}, "Expected only the metric and raw-log panels"
    assert {target["datasource"]["uid"] for panel in panels.values() for target in panel["targets"]} == {"demo-loki"}
    started_ms = str(int(RUN) // 1_000_000 - 3000)

    def query_panel(query):
        result = grafana("/api/ds/query", {"from": started_ms, "to": str(time.time_ns() // 1_000_000), "queries": [query]})
        response = result["results"][query["refId"]]
        assert response["status"] == 200, response
        return response.get("frames", [])

    for panel_id, evidence in {
        1: "connection authorized:",
        2: "password authentication failed",
        3: "AUDIT: ",
    }.items():
        panel = panels[panel_id]
        assert panel["type"] == "logs"
        query = dict(panel["targets"][0], intervalMs=1000, maxDataPoints=1000, maxLines=1000)

        def marker_in_panel():
            return any(SCHEMA in value and evidence in value for frame in query_panel(query)
                       for column in frame["data"]["values"] for value in column if isinstance(value, str))

        wait_for(panel["title"] + " returns the synthetic marker", marker_in_panel)

    for panel_id in (10, 11, 12, 13):
        panel = panels[panel_id]
        assert panel["type"] == "timeseries"
        assert panel["targets"][0]["queryType"] == "range"
        query = dict(panel["targets"][0], intervalMs=5000, maxDataPoints=200)

        def metric_samples():
            frames = query_panel(query)
            if not frames:
                return False
            assert len(frames) == 1, "Raw streams were not reduced to a single series"
            frame = frames[0]
            executed = frame["schema"]["meta"]["executedQueryString"]
            step = re.search(r"\[([\w.]+)\]\)\)\s+Step: ([\w.]+)", executed)
            assert step and step[1] == step[2], executed
            fields = frame["schema"]["fields"]
            assert [field["type"] for field in fields] == ["time", "number"]
            times, counts = frame["data"]["values"]
            assert len(times) == len(counts) and times == sorted(set(times))
            return any(isinstance(count, (int, float)) and count > 0 and count % 1 == 0 for count in counts)

        wait_for(panel["title"] + " returns live numeric samples", metric_samples)
        if panel_id == 12:
            empty_query = dict(query, expr=query["expr"].replace(" | json", f' |= "never_{RUN}" | json', 1))
            assert not query_panel(empty_query), "No matches should be no data, not zero/success"

    print("PASS Grafana: 4 live count_over_time matrices with window = step, no-data behavior, and 3 raw drilldowns", flush=True)


def verify_raw_explore(detail):
    link = href(detail, label="Искать в Grafana")
    assert link, "No raw-log drill-down for the matching fixture"
    destination = urlsplit(link)
    assert destination._replace(query="").geturl() == GRAFANA + "/explore"
    params = parse_qs(destination.query)
    assert set(params) == {"schemaVersion", "orgId", "panes"}
    assert params["schemaVersion"] == ["1"] and params["orgId"] == ["1"]
    pane, = json.loads(params["panes"][0]).values()
    uid = pane["datasource"]
    query, = pane["queries"]
    datasource = grafana("/api/datasources/uid/" + uid)
    assert uid == "demo-loki" and datasource["type"] == "loki" and datasource["url"] == "http://loki:3100"
    assert query["datasource"] == {"type": "loki", "uid": uid}
    assert query["queryType"] == "range" and query["expr"] == '{job="postgres-audit",source="demo"}'
    from_ms, to_ms = (int(pane["range"][key]) for key in ("from", "to"))
    event_at = datetime.fromisoformat(re.search(r'<time datetime="([^"]+)"', html.unescape(detail))[1])
    at_ms = (event_at - datetime(1970, 1, 1, tzinfo=timezone.utc)) // datetime.resolution // 1000
    assert (from_ms, to_ms) == (at_ms - 30_000, at_ms + 30_000)

    def raw_fixture():
        result = grafana("/api/ds/query", dict(pane["range"], queries=[dict(query, maxLines=1000, intervalMs=1000)]))
        return any("AUDIT: " in value and f"UPDATE {SCHEMA}.evidence SET note='synthetic' /* WHERE id=1 */" in value
                   for frame in result["results"][query["refId"]]["frames"]
                   for column in frame["data"]["values"] for value in column if isinstance(value, str))

    wait_for("Grafana Explore query with the pinned range returns the known raw UPDATE", raw_fixture)
    print("PASS Auditor detail uses the provisioned Explore source and finds the known raw UPDATE within ±30 s", flush=True)


def verify_pagination():
    psql(f"CREATE TABLE {SCHEMA}.paged (id integer); INSERT INTO {SCHEMA}.paged VALUES (1)")
    psql(";".join(f"UPDATE {SCHEMA}.paged SET id={row}" for row in range(60)))
    def two_pages(route):
        first = web(route)
        next_page = href(first, rel="next")
        if not next_page:
            return False
        second = web(next_page)
        prev_page = href(second, rel="prev")
        first_ids, second_ids = (re.findall(r'/History\?id=([0-9A-F]{64})', page) for page in (first, second))
        return (next_page and prev_page and len(first_ids) == 50 and second_ids
                and not set(first_ids) & set(second_ids)
                and re.findall(r'/History\?id=([0-9A-F]{64})', web(prev_page)) == first_ids
                and (first + second).count(SCHEMA + ".paged") >= 60)

    def filtered_warnings():
        first = web("/Warnings?" + urlencode(dict(q=SCHEMA + ".paged", rule="wide-update", period="1h")))
        next_page = href(first, rel="next")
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
    before = fixture_dump()
    session = subprocess.Popen(COMPOSE + ["exec", "-T", "-e", "PGPASSWORD=demo-limited", "-e", "PGAPPNAME=" + SCHEMA,
                               "postgres", "psql", "-Xw", "-h", "postgres", "-U", "demo_limited", "-d", "demo", "-c", "SELECT pg_sleep(45)"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        pid = wait_for("active synthetic session", lambda: psql(
            f"SELECT pid FROM pg_stat_activity WHERE usename='demo_limited' AND application_name='{SCHEMA}'"))
        session_link = wait_for("active session has a matching historical connection", lambda: href(
            object_row(web("/Sessions?scope=database&activity=active"), f'>{pid}</th>')))
        linked = html.unescape(web(session_link))
        rows = re.findall(r"<tbody>(.*?)</tbody>", linked, re.S)
        assert len(rows) == 1 and "Подключение" in rows[0] and "demo_limited" in rows[0]
        assert "demo_observer" not in rows[0] and session_link.startswith("/History?session=")
        assert f">{SCHEMA}</td>" in rows[0], "application_name absent from normalized session history"
        event_link = href(rows[0])
        assert event_link and re.fullmatch(r"/History\?id=[0-9A-F]{64}", event_link)
        event = html.unescape(web(event_link))
        assert 'id="role-context">Роль и права в текущем каталоге' in event and "<strong>demo_limited</strong>" in event
        assert re.search(r'/Privileges\?role=\d+#object-acl', event), "Missing current catalog link"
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

    assert "Профиль не активирован" in activate(host=""), "Blank host was not rejected"
    rejected = activate(role="demo_limited", password=FORM_SECRET)
    assert "Профиль не активирован" in rejected and FORM_SECRET not in rejected
    assert "(роль demo_observer)" in html.unescape(web("/"))
    assert "Профиль не активирован" in activate(role="demo_admin", password="demo-admin")
    activate(role="demo_limited", password="demo-limited")
    wait_for("limited profile", lambda: health("available", "available", False))
    assert "Расширенная статистика не подтверждена" in html.unescape(web("/Sessions"))
    activate()
    wait_for("original profile restored", lambda: health("available", "available", True))
    def limited_session_history():
        rows = re.findall(r"<tr>.*?</tr>", html.unescape(web("/History?routine=true")), re.S)
        return all(any(label in row and "demo_limited" in row for row in rows)
                   for label in ("Подключение", "Завершение сеанса", "Ошибка входа"))
    wait_for("connection, disconnect and invalid login history", limited_session_history)
    wait_for("disconnection belongs to the previously active session", lambda: "Завершение сеанса" in html.unescape(web(session_link)))
    wait_for("configured address warning",
             lambda: "<code>unknown-address</code>" in web("/Warnings?rule=unknown-address"))
    print("PASS invalid/empty/superuser form rejected; limited/full profile and connection history; address rule", flush=True)

    privileges = html.unescape(web("/Privileges"))
    summary = privileges.split('aria-labelledby="sensitive">', 1)[1].split("</section>", 1)[0]
    assert "SUPERUSER в кластере:</strong> demo_admin" in summary and "fixture.sample" in summary
    privileges = html.unescape(web("/Privileges?schema=fixture&table=sample"))
    sensitive = privileges.split('aria-labelledby="sensitive">', 1)[1].split("</section>", 1)[0]
    assert "SUPERUSER в кластере:</strong> demo_admin" in sensitive and "fixture.sample" in sensitive
    assert "<strong>SELECT</strong>: напрямую" in object_row(sensitive, ">demo_direct</a>")
    nested_access = object_row(sensitive, ">demo_nested</a>")
    assert "<strong>SELECT</strong>: наследование через demo_parent" in nested_access
    assert "<strong>REFERENCES</strong>: PUBLIC" in nested_access
    print("PASS application label, current role link and operator-selected sensitive table ACL provenance", flush=True)

    psql(f"CREATE SCHEMA {SCHEMA}; CREATE TABLE {SCHEMA}.evidence (id integer, note text); "
         f"INSERT INTO {SCHEMA}.evidence VALUES (1,'synthetic'); "
         f"CREATE TABLE {SCHEMA}.discard (id integer);")
    role = psql("SELECT oid FROM pg_roles WHERE rolname='demo_direct'")
    privilege_page = f"/Privileges?role={role}"
    psql(f"GRANT SELECT ON {SCHEMA}.evidence TO demo_direct")
    wait_for("GRANT in snapshot", lambda: "<strong>SELECT</strong>" in object_row(web(privilege_page), SCHEMA + ".evidence"))
    assert psql(f"SELECT has_table_privilege('demo_direct','{SCHEMA}.evidence','SELECT')") == "t"
    psql(f"REVOKE SELECT ON {SCHEMA}.evidence FROM demo_direct")
    wait_for("REVOKE in snapshot", lambda: (row := object_row(web(privilege_page), SCHEMA + ".evidence")) and
             "<strong>SELECT</strong>" not in row)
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
    verify_raw_explore(warning_detail)

    overview = web("/")
    nav = overview.split('<nav class="site-nav"', 1)[1].split("</nav>", 1)[0]
    assert re.findall(r'<a\s[^>]*?href="([^"]+)"', nav) == ["/", "/Warnings", "/Sessions", "/Privileges"]
    assert href(overview, label="Открыть Grafana") == GRAFANA + "/d/postgres-audit-demo?from=now-1h&to=now"
    assert "<svg" not in overview and SCHEMA not in overview
    trend = web("/WarningTrend?range=6h")
    assert re.search(r'Подозрительные SQL-события</span><strong data-count="[1-9]\d*"', trend)
    assert 'href="/WarningTrend?range=6h" aria-current="true"' in trend or 'aria-current="true" href="/WarningTrend?range=6h"' in trend
    ranking = web("/DdlRanking?range=6h")
    admin = object_row(ranking, '>demo_admin</th>')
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
        "<td>DDL</td>" in row and '<td class="identifier">demo_admin</td>' in row for row in ddl_rows)
    print("PASS overview and source states, separate SQL trend and DDL ranking linked to matching history", flush=True)
    filtered = re.findall(r"<tr>.*?</tr>", html.unescape(web("/History?kind=3")), re.S)[1:]
    assert filtered and all("Ошибка входа" in row for row in filtered)
    activate(database="demo_other")
    wait_for("second database", lambda: health("available", "available", True) and "<strong>demo_other</strong>" in web("/History"))
    assert SCHEMA not in web("/History") and SCHEMA not in web("/Warnings") and SCHEMA not in web("/Privileges")
    assert "fixture.sample" not in web("/Privileges")
    assert "Сохранённых записей для этого выбора нет" in html.unescape(web(session_link))
    out_of_scope = web(warning_route)
    assert "Предупреждение недоступно" in out_of_scope and "Искать в Grafana" not in out_of_scope
    assert href(web("/"), label="Открыть Grafana")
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
        assert "Показаны только уже сохранённые" in outage_history and object_row(outage_history, history_marker)
        assert re.search(r'<h3>Loki</h3><span class="badge (?:danger|pending)">(?:Недоступен|Чтение неполное)</span>', html.unescape(web("/")))
        outage_trend = html.unescape(web(trend_route))
        assert "Показаны только уже сохранённые данные" in outage_trend
        assert "Заблокирован интервал Loki" in outage_trend and 'data-count=' in outage_trend
        outage_warnings = web(warning_search)
        assert "Показаны только уже сохранённые предупреждения" in outage_warnings and SCHEMA + ".evidence" in outage_warnings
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
    assert "Снимок устарел" in html.unescape(web("/Privileges"))
    assert '<h3>PostgreSQL</h3><span class="badge danger">Недоступен</span>' in html.unescape(web("/"))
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
    verify_dashboard()
    verify_pagination()

    # Last check: the intentionally unsupported demo record leaves a persistent coverage gap.
    psql(f"DO $$ BEGIN RAISE LOG 'AUDIT: {SCHEMA} synthetic unsupported layout'; END $$")
    wait_for("Loki reports incomplete normalization", lambda: health("available", "incomplete", True)
             and "Сохранена неполная история" in html.unescape(web("/")))
    for route in (warning_search, warning_route, trend_route, "/DdlRanking?range=6h"):
        assert "Сохранена неполная история" in html.unescape(web(route))
    assert SCHEMA + ".evidence" in web(warning_route) and "data-count=" in web(trend_route)
    print("PASS incomplete Loki history is visible without hiding retained details or SQL activity", flush=True)
    print(f"Full acceptance passed ({SCHEMA}); disposable objects kept for UI inspection.", flush=True)


if __name__ == "__main__":
    try:
        main()
    finally:
        compose("start", "postgres", "loki", "auditor", check=False)
