#!/usr/bin/env python3
"""Focused checks against a running demo, with no persistent fixture changes."""
import argparse
import html
import re
from urllib.parse import urlencode

from acceptance import RUN, compose, health, href, object_row, panel_login, psql, wait_for, web


def pipeline(marker):
    def events_visible():
        rows = [row for row in re.findall(r"<tr>.*?</tr>", web("/History"), re.S) if marker in row]
        return len(rows) == 2 and all(
            sum(f"<td>{command}</td>" in row for row in rows) == 1
            for command in ("CREATE TABLE", "INSERT")
        )

    wait_for("same marker in normalized Auditor history", events_visible)


def panel():
    overview = web("/")
    token = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', overview)
    assert token, "logout form is missing its antiforgery token"
    web("/Logout", {"__RequestVerificationToken": html.unescape(token[1])})
    assert "<h1>Вход</h1>" in html.unescape(web("/History")), "logout did not close access to History"
    print("PASS panel logout closes access to History")


def disconnect():
    application = f"smoke_disconnect_{RUN}"
    compose("exec", "-T", "-e", "PGPASSWORD=demo-limited", "-e", f"PGAPPNAME={application}",
            "postgres", "psql", "-Xw", "-h", "127.0.0.1", "-U", "demo_limited", "-d", "demo", "-c", "SELECT 1")
    row = wait_for("marked disconnection in History", lambda: object_row(
        html.unescape(web("/History?kind=2")), f"<td>{application}</td>"))
    assert "<td>Завершение сеанса</td>" in row and "<td>demo_limited</td>" in row, row
    detail_route = href(row)
    assert detail_route, "disconnection details link missing"
    session_route = href(web(detail_route), label="История сеанса")
    assert session_route, "disconnection session link missing"
    session = html.unescape(web(session_route))
    rows = [row for row in re.findall(r"<tr>.*?</tr>", session, re.S) if f"<td>{application}</td>" in row]
    assert len(rows) == 2 and all(
        sum(f"<td>{kind}</td>" in row for row in rows) == 1
        for kind in ("Подключение", "Завершение сеанса")
    ), rows
    print("PASS connection and disconnection are linked to the same PostgreSQL session")


def login_failure():
    role = f"smoke_login_{RUN}"
    rejected = compose("exec", "-T", "-e", "PGPASSWORD=wrong-demo-only", "postgres",
                       "psql", "-Xw", "-h", "127.0.0.1", "-U", role, "-d", "demo", "-c", "SELECT 1", check=False)
    assert rejected.returncode != 0 and "password authentication failed" in rejected.stderr, rejected.stderr
    row = wait_for("marked login failure in History", lambda: object_row(
        html.unescape(web("/History?kind=3")), f"<td>{role}</td>"))
    assert "<td>Ошибка входа</td>" in row, row
    detail_route = href(row)
    assert detail_route, "login failure details link missing"
    detail = html.unescape(web(detail_route))
    assert "<td>База</td><td>demo</td>" in detail, "login failure belongs to the wrong database"
    assert href(detail, label="История сеанса") is None, "rejected login linked to an established session"
    assert "wrong-demo-only" not in detail, "password exposed in login failure details"
    print("PASS rejected PostgreSQL login is recorded without a session link")


def privileges():
    native = psql(
        "SELECT rolname, has_table_privilege(oid, 'fixture.sample', 'SELECT'), "
        "has_table_privilege(oid, 'fixture.sample', 'REFERENCES') FROM pg_roles "
        "WHERE rolname IN ('demo_direct', 'demo_nested', 'demo_public_only') ORDER BY rolname"
    )
    assert native.splitlines() == ["demo_direct|t|t", "demo_nested|t|t", "demo_public_only|f|t"], native
    page = html.unescape(web("/Privileges?schema=fixture&table=sample"))
    direct = object_row(page, ">demo_direct</a>")
    nested = object_row(page, ">demo_nested</a>")
    public = object_row(page, ">demo_public_only</a>")
    assert "SELECT: напрямую" in direct, "direct SELECT grant missing"
    assert "SELECT: наследование через demo_parent" in nested, "nested SELECT grant missing"
    assert "REFERENCES: PUBLIC" in public and "SELECT:" not in public, "incorrect PUBLIC privileges"
    print("PASS current privilege provenance agrees with PostgreSQL")


def warnings():
    schema = f"smoke_warning_{RUN}"
    table = f"{schema}.probe"
    literal = f"private_fixture_{RUN}"
    psql(f"BEGIN; CREATE SCHEMA {schema}; CREATE TABLE {table} (id integer, note text); "
         f"INSERT INTO {table} VALUES (1, 'initial'); "
         f"UPDATE {table} SET note = '{literal}' WHERE id = 1; "
         f"UPDATE {table} SET note = '{literal}'; ROLLBACK;")
    assert psql(f"SELECT to_regclass('{table}') IS NULL") == "t", "fixture table survived rollback"
    search = "/Warnings?" + urlencode(dict(q=table, rule="wide-update", period="1h"))

    def updates_visible():
        rows = re.findall(r"<tr>.*?</tr>", web("/History"), re.S)
        return sum(table in row and "<td>UPDATE</td>" in row for row in rows) == 2

    wait_for("both UPDATE records in History", updates_visible)
    route = wait_for("wide UPDATE warning", lambda: href(web(search), label="Открыть событие"))
    results = web(search)
    assert results.count(">Открыть событие</a>") == 1, "expected exactly one wide-update warning"
    detail = html.unescape(web(route))
    assert "Причина предупреждения" in detail and table in detail and "WHERE: нет" in detail
    assert literal not in detail and literal not in results, "SQL literal exposed in warning UI"
    print("PASS only UPDATE without WHERE warns, and its SQL literal stays masked")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    scenarios = {"privileges": privileges, "warnings": warnings, "disconnect": disconnect,
                 "login-failure": login_failure, "panel": panel}
    parser.add_argument("scenario", choices=("all", *scenarios, "pipeline"))
    parser.add_argument("--marker", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (args.scenario == "pipeline") != bool(args.marker):
        parser.error("--marker is required only for the pipeline check")

    wait_for("demo sources available", lambda: health("available", "available"))
    panel_login()
    if args.scenario == "pipeline":
        pipeline(args.marker)
        return
    if args.scenario == "all":
        for run in scenarios.values():
            run()
    else:
        scenarios[args.scenario]()


if __name__ == "__main__":
    main()
