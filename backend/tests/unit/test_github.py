"""Unit tests for the github module."""

import httpx
import jwt
import pytest
from hamcrest import assert_that, contains_exactly, contains_string, equal_to, has_entries, has_length, is_not
from prometheus_client import CollectorRegistry, generate_latest

from tarapulse.github import (
    Alert,
    Scan,
    SecurityCollector,
    Snapshot,
    code_scanning_alert,
    poll,
)
from tarapulse.testing.github import FakeGitHub, private_key

REPOSITORY = {"full_name": "org/repo"}


def code_scanning(rule):
    return {"number": 1, "repository": REPOSITORY, "html_url": "https://github.com/org/repo/security/code-scanning/1", "rule": rule}


@pytest.mark.parametrize("rule, expected", [
    pytest.param({"id": "CVE-1", "security_severity_level": "critical", "severity": "error"}, "critical", id="security severity"),
    pytest.param({"id": "zizmor/a", "security_severity_level": None, "severity": "error"}, "high", id="error"),
    pytest.param({"id": "zizmor/a", "security_severity_level": None, "severity": "warning"}, "medium", id="warning"),
    pytest.param({"id": "zizmor/a", "security_severity_level": None, "severity": "note"}, "low", id="note"),
    pytest.param({"id": "zizmor/a", "security_severity_level": None, "severity": None}, "unknown", id="none"),
])
def test_code_scanning_alert_severity(rule, expected):
    """A code scanning alert should take its security severity, else its level's, else unknown."""
    alert = code_scanning_alert(code_scanning(rule))

    assert_that(alert.severity, equal_to(expected))


def test_poll_alerts():
    """Polling should list the open alerts of each kind."""
    github = FakeGitHub({
        "GET /orgs/org/code-scanning/alerts": httpx.Response(200, json=[
            code_scanning({"id": "CVE-1", "description": "libssl: overflow", "security_severity_level": "high"}),
        ]),
        "GET /orgs/org/dependabot/alerts": httpx.Response(200, json=[{
            "number": 2, "repository": REPOSITORY, "html_url": "https://github.com/org/repo/security/dependabot/2",
            "security_advisory": {"severity": "critical", "summary": "Remote code execution"},
        }]),
        "GET /orgs/org/secret-scanning/alerts": httpx.Response(200, json=[{
            "number": 3, "repository": REPOSITORY, "html_url": "https://github.com/org/repo/security/secret-scanning/3",
            "secret_type_display_name": "GitHub Personal Access Token",
        }]),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": []}),
    })

    snapshot = poll(github.app(), "security-scan.yml")

    assert_that(snapshot.alerts, contains_exactly(
        Alert("org/repo", "code_scanning", "1", "high", "libssl: overflow", "https://github.com/org/repo/security/code-scanning/1"),
        Alert("org/repo", "dependabot", "2", "critical", "Remote code execution", "https://github.com/org/repo/security/dependabot/2"),
        Alert("org/repo", "secret_scanning", "3", "unknown", "GitHub Personal Access Token", "https://github.com/org/repo/security/secret-scanning/3"),
    ))


def empty_listings():
    return {
        f"GET /orgs/org/{kind}/alerts": httpx.Response(200, json=[])
        for kind in ("code-scanning", "dependabot", "secret-scanning")
    }


def test_poll_hides_secrets():
    """Polling should ask GitHub to hide the secrets of secret scanning alerts."""
    github = FakeGitHub({**empty_listings(), "GET /installation/repositories": httpx.Response(200, json={"repositories": []})})

    poll(github.app(), "security-scan.yml")

    [request] = [r for r in github.requests if r.url.path == "/orgs/org/secret-scanning/alerts"]
    assert_that(dict(request.url.params), has_entries(hide_secret="true"))


def test_poll_follows_next_links():
    """Polling should list the alerts of every page."""
    next_link = {"Link": '<https://api.github.com/orgs/org/code-scanning/alerts?page=2>; rel="next"'}

    def code_scanning_pages(request):
        if request.url.params.get("page") == "2":
            return httpx.Response(200, json=[code_scanning({"id": "CVE-2"})])
        return httpx.Response(200, json=[code_scanning({"id": "CVE-1"})], headers=next_link)

    github = FakeGitHub({
        **empty_listings(),
        "GET /orgs/org/code-scanning/alerts": code_scanning_pages,
        "GET /installation/repositories": httpx.Response(200, json={"repositories": []}),
    })

    snapshot = poll(github.app(), "security-scan.yml")

    assert_that([a.title for a in snapshot.alerts], contains_exactly("CVE-1", "CVE-2"))


def test_poll_scans():
    """Polling should give the last run of each unarchived repository with the workflow."""
    github = FakeGitHub({
        **empty_listings(),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [
            {"full_name": "org/passed", "archived": False, "default_branch": "main"},
            {"full_name": "org/failed", "archived": False, "default_branch": "main"},
            {"full_name": "org/archived", "archived": True, "default_branch": "main"},
            {"full_name": "org/without", "archived": False, "default_branch": "main"},
        ]}),
        "GET /repos/org/passed/actions/workflows/security-scan.yml/runs": httpx.Response(200, json={"workflow_runs": [
            {"updated_at": "2026-12-28T07:10:00Z", "conclusion": "success"},
        ]}),
        "GET /repos/org/failed/actions/workflows/security-scan.yml/runs": httpx.Response(200, json={"workflow_runs": [
            {"updated_at": "2026-12-28T07:20:00Z", "conclusion": "failure"},
        ]}),
        "GET /repos/org/archived/actions/workflows/security-scan.yml/runs": httpx.Response(200, json={"workflow_runs": [
            {"updated_at": "2026-12-28T07:30:00Z", "conclusion": "failure"},
        ]}),
    })

    snapshot = poll(github.app(), "security-scan.yml")

    assert_that(snapshot.scans, contains_exactly(
        Scan("org/passed", 1798441800.0, True),
        Scan("org/failed", 1798442400.0, False),
    ))


@pytest.mark.parametrize("routes", [
    pytest.param({"GET /orgs/org/code-scanning/alerts": httpx.Response(500)}, id="alerts"),
    pytest.param({
        **empty_listings(),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [
            {"full_name": "org/repo", "archived": False, "default_branch": "main"},
        ]}),
        "GET /repos/org/repo/actions/workflows/security-scan.yml/runs": httpx.Response(500),
    }, id="runs"),
])
def test_poll_failure(routes):
    """Polling should raise when GitHub fails."""
    github = FakeGitHub(routes)

    with pytest.raises(httpx.HTTPStatusError):
        poll(github.app(), "security-scan.yml")


def test_token_reused():
    """The app should request one installation token while it's valid."""
    github = FakeGitHub({**empty_listings(), "GET /installation/repositories": httpx.Response(200, json={"repositories": []})})
    app = github.app()

    poll(app, "security-scan.yml")
    poll(app, "security-scan.yml")

    token_requests = [r for r in github.requests if r.url.path.endswith("/access_tokens")]
    assert_that(token_requests, has_length(1))


def test_app_jwt():
    """The app's JWT should be signed with its key and issued by its ID."""
    github = FakeGitHub({})

    token = github.app().app_jwt(2_000_000_000)

    claims = jwt.decode(token, private_key().public_key(), algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
    assert_that(claims, has_entries(iss="app", iat=1_999_999_940, exp=2_000_000_540))


def test_collector_exports_snapshot():
    """The collector should export the snapshot's alerts, scans and poll time."""
    collector = SecurityCollector()
    collector.snapshot = Snapshot(
        alerts=[Alert("org/repo", "dependabot", "2", "critical", "RCE", "https://github.com/org/repo/security/dependabot/2")],
        scans=[Scan("org/repo", 1798441800.0, False)],
        timestamp=1798441900.0,
    )
    registry = CollectorRegistry()
    registry.register(collector)

    metrics = generate_latest(registry).decode()

    assert_that(metrics, contains_string(
        'github_security_alert_open{github_severity="critical",kind="dependabot",number="2",repository="org/repo",'
        'title="RCE",url="https://github.com/org/repo/security/dependabot/2"} 1.0'
    ))
    assert_that(metrics, contains_string('github_security_scan_last_run_timestamp_seconds{repository="org/repo"} 1.7984418e+09'))
    assert_that(metrics, contains_string('github_security_scan_last_run_success{repository="org/repo"} 0.0'))
    assert_that(metrics, contains_string("github_security_last_poll_timestamp_seconds 1.7984419e+09"))


def test_collector_before_poll():
    """The collector should export nothing before the first poll."""
    registry = CollectorRegistry()
    registry.register(SecurityCollector())

    metrics = generate_latest(registry).decode()

    assert_that(metrics, is_not(contains_string("github_")))
