"""Unit tests for the github module."""

import httpx
import jwt
import pytest
from hamcrest import (
    assert_that,
    contains_exactly,
    contains_string,
    equal_to,
    has_entries,
    has_length,
    is_not,
)
from prometheus_client import CollectorRegistry, generate_latest

from tarapulse.github import (
    Alert,
    Scan,
    SecurityCollector,
    State,
    code_scanning_alert,
    conclusion_status,
    describe,
    poll,
    report,
)
from tarapulse.testing.github import FakeGitHub, private_key

REPOSITORY = {"full_name": "org/repo"}
RUNS_URL = "GET /repos/org/repo/actions/workflows/security-scan.yml/runs"


def code_scanning(rule, number=1):
    return {"number": number, "repository": REPOSITORY, "html_url": f"https://github.com/org/repo/security/code-scanning/{number}", "rule": rule}


def dependabot(number=2):
    return {
        "number": number, "repository": REPOSITORY, "html_url": f"https://github.com/org/repo/security/dependabot/{number}",
        "security_advisory": {"severity": "critical", "summary": "Remote code execution"},
    }


def repo(name="repo", archived=False):
    return {"name": name, "full_name": f"org/{name}", "archived": archived, "default_branch": "main"}


def routes(**overrides):
    """Routes of an organization without alerts nor repositories, but `overrides`."""
    return {
        "GET /orgs/org/code-scanning/alerts": httpx.Response(200, json=[]),
        "GET /orgs/org/dependabot/alerts": httpx.Response(200, json=[]),
        "GET /orgs/org/secret-scanning/alerts": httpx.Response(200, json=[]),
        "GET /orgs/org/repos": httpx.Response(200, json=[]),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": []}),
        **overrides,
    }


def run_routes(repos, runs):
    """Routes with `repos`, all installed, and `runs`, a handler or a response of org/repo's workflow."""
    return routes(**{
        "GET /orgs/org/repos": httpx.Response(200, json=repos),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": repos}),
        RUNS_URL: runs,
    })


def runs_by_status(completed, success):
    """Handler answering the completed and the successful runs."""
    def handler(request):
        runs = completed if request.url.params["status"] == "completed" else success
        return httpx.Response(200, json={"workflow_runs": runs})
    return handler


def polled(github, state=None, excluded=frozenset()):
    state = state or State()
    poll(github.app(), state, "security-scan.yml", set(excluded))
    return state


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


@pytest.mark.parametrize("conclusion, expected", [
    ("success", "success"),
    ("failure", "failure"),
    ("timed_out", "failure"),
    ("startup_failure", "failure"),
    ("cancelled", "incomplete"),
    ("skipped", "incomplete"),
    ("neutral", "incomplete"),
    ("action_required", "incomplete"),
    ("stale", "incomplete"),
    ("", "unknown"),
    ("new_conclusion", "unknown"),
])
def test_conclusion_status(conclusion, expected):
    """A run's conclusion should give a success, failure, incomplete or unknown status."""
    assert_that(conclusion_status(conclusion), equal_to(expected))


def test_poll_alerts():
    """Polling should list the open alerts of each kind."""
    github = FakeGitHub(routes(**{
        "GET /orgs/org/code-scanning/alerts": httpx.Response(200, json=[
            code_scanning({"id": "CVE-1", "description": "libssl: overflow", "security_severity_level": "high"}),
        ]),
        "GET /orgs/org/dependabot/alerts": httpx.Response(200, json=[dependabot()]),
        "GET /orgs/org/secret-scanning/alerts": httpx.Response(200, json=[{
            "number": 3, "repository": REPOSITORY, "html_url": "https://github.com/org/repo/security/secret-scanning/3",
            "secret_type_display_name": "GitHub Personal Access Token",
        }]),
    }))

    state = polled(github)

    assert_that(state.alerts, equal_to({
        "code_scanning": [Alert("org/repo", "code_scanning", "1", "high", "libssl: overflow", "https://github.com/org/repo/security/code-scanning/1")],
        "dependabot": [Alert("org/repo", "dependabot", "2", "critical", "Remote code execution", "https://github.com/org/repo/security/dependabot/2")],
        "secret_scanning": [Alert("org/repo", "secret_scanning", "3", "unknown", "GitHub Personal Access Token", "https://github.com/org/repo/security/secret-scanning/3")],
    }))


def test_poll_hides_secrets():
    """Polling should ask GitHub to hide the secrets of secret scanning alerts."""
    github = FakeGitHub(routes())

    polled(github)

    [request] = [r for r in github.requests if r.url.path == "/orgs/org/secret-scanning/alerts"]
    assert_that(dict(request.url.params), has_entries(hide_secret="true"))


def test_poll_follows_next_links():
    """Polling should list the alerts of every page."""
    next_link = {"Link": '<https://api.github.com/orgs/org/code-scanning/alerts?page=2>; rel="next"'}

    def pages(request):
        if request.url.params.get("page") == "2":
            return httpx.Response(200, json=[code_scanning({"id": "CVE-2"}, 2)])
        return httpx.Response(200, json=[code_scanning({"id": "CVE-1"})], headers=next_link)

    github = FakeGitHub(routes(**{"GET /orgs/org/code-scanning/alerts": pages}))

    state = polled(github)

    assert_that([a.title for a in state.alerts["code_scanning"]], contains_exactly("CVE-1", "CVE-2"))


def test_poll_alert_source_failure_keeps_last_results():
    """A source that fails should keep its last alerts and be down, while the others update."""
    state = polled(FakeGitHub(routes(**{"GET /orgs/org/dependabot/alerts": httpx.Response(200, json=[dependabot(2)])})))
    github = FakeGitHub(routes(**{
        "GET /orgs/org/dependabot/alerts": httpx.Response(500),
        "GET /orgs/org/code-scanning/alerts": httpx.Response(200, json=[code_scanning({"id": "CVE-1"})]),
    }))

    polled(github, state)

    assert_that([a.number for a in state.alerts["dependabot"]], contains_exactly("2"))
    assert_that([a.title for a in state.alerts["code_scanning"]], contains_exactly("CVE-1"))
    assert_that(state.up, has_entries(dependabot=False, code_scanning=True))


def test_poll_alert_source_failure_before_success():
    """A source that never succeeded should have no alerts, rather than an empty list, and be down."""
    github = FakeGitHub(routes(**{"GET /orgs/org/dependabot/alerts": httpx.Response(500)}))

    state = polled(github)

    assert_that(state.alerts, is_not(has_entries(dependabot=[])))
    assert_that(state.up, has_entries(dependabot=False))


def test_poll_alert_source_recovery():
    """A source that succeeds again should replace its alerts and be up."""
    state = polled(FakeGitHub(routes(**{"GET /orgs/org/dependabot/alerts": httpx.Response(500)})))

    polled(FakeGitHub(routes(**{"GET /orgs/org/dependabot/alerts": httpx.Response(200, json=[dependabot(4)])})), state)

    assert_that([a.number for a in state.alerts["dependabot"]], contains_exactly("4"))
    assert_that(state.up, has_entries(dependabot=True))


@pytest.mark.parametrize("runs, expected", [
    pytest.param(
        runs_by_status([{"updated_at": "2026-12-28T07:10:00Z", "conclusion": "success"}], []),
        Scan("org/repo", "success", "success", 1798441800.0), id="success",
    ),
    pytest.param(
        runs_by_status(
            [{"updated_at": "2026-12-28T07:20:00Z", "conclusion": "timed_out"}],
            [{"updated_at": "2026-12-21T07:10:00Z", "conclusion": "success"}],
        ),
        Scan("org/repo", "failure", "timed_out", 1797837000.0), id="failure after a success",
    ),
    pytest.param(
        runs_by_status([{"updated_at": "2026-12-28T07:20:00Z", "conclusion": "skipped"}], []),
        Scan("org/repo", "incomplete", "skipped", None), id="incomplete without a success",
    ),
    pytest.param(runs_by_status([], []), Scan("org/repo", "never_completed"), id="never completed"),
    pytest.param(httpx.Response(404), Scan("org/repo", "missing"), id="missing workflow"),
])
def test_poll_scan(runs, expected):
    """Polling should give the scan's status and its last success."""
    github = FakeGitHub(run_routes([repo()], runs))

    state = polled(github)

    assert_that(state.scans, equal_to({"org/repo": expected}))


def test_poll_scan_inaccessible():
    """A repository outside the app's installation should be inaccessible, while the installed ones update."""
    github = FakeGitHub(routes(**{
        "GET /orgs/org/repos": httpx.Response(200, json=[repo(), repo("outside")]),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [repo()]}),
        RUNS_URL: runs_by_status([], []),
    }))

    state = polled(github)

    assert_that(state.scans, equal_to({
        "org/repo": Scan("org/repo", "never_completed"),
        "org/outside": Scan("org/outside", "inaccessible"),
    }))
    assert_that(state.up, has_entries(workflow_runs=True))


@pytest.mark.parametrize("excluded, complete", [
    pytest.param(set(), False, id="expected"),
    pytest.param({"outside"}, True, id="excluded"),
])
def test_report_inaccessible(excluded, complete):
    """The report should be incomplete for an inaccessible expected repository, but not an excluded one."""
    github = FakeGitHub(routes(**{
        "GET /orgs/org/repos": httpx.Response(200, json=[repo(), repo("outside")]),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [repo()]}),
        RUNS_URL: runs_by_status([], []),
    }))
    state = polled(github, excluded=excluded)

    _, ok = report(state)

    assert_that(ok, equal_to(complete))


def test_poll_expected_repositories():
    """The expected repositories should be the unarchived ones that aren't excluded."""
    repos = [repo("repo"), repo("old", archived=True), repo("fork")]
    github = FakeGitHub(run_routes(repos, httpx.Response(404)))

    state = polled(github, excluded={"fork"})

    assert_that(state.expected, contains_exactly("org/repo"))
    assert_that(list(state.scans), contains_exactly("org/repo"))


def test_poll_scan_failure_keeps_last_scan():
    """A repository whose runs fail should keep its last scan, while the source is down."""
    success = runs_by_status([{"updated_at": "2026-12-28T07:10:00Z", "conclusion": "success"}], [])
    state = polled(FakeGitHub(run_routes([repo()], success)))

    polled(FakeGitHub(run_routes([repo()], httpx.Response(500))), state)

    assert_that(state.scans["org/repo"].status, equal_to("success"))
    assert_that(state.up, has_entries(workflow_runs=False))


def test_poll_scan_failure_before_success():
    """A repository whose runs never loaded should be unknown."""
    github = FakeGitHub(run_routes([repo()], httpx.Response(500)))

    state = polled(github)

    assert_that(state.scans, equal_to({"org/repo": Scan("org/repo", "unknown")}))


def test_poll_repository_listing_failure_keeps_last_scans():
    """Failing to list the repositories should keep the last scans and expected repositories."""
    state = polled(FakeGitHub(run_routes([repo()], runs_by_status([], []))))

    polled(FakeGitHub(routes(**{"GET /orgs/org/repos": httpx.Response(500)})), state)

    assert_that(state.expected, contains_exactly("org/repo"))
    assert_that(state.scans, equal_to({"org/repo": Scan("org/repo", "never_completed")}))
    assert_that(state.up, has_entries(workflow_runs=False))


def test_token_reused():
    """The app should request one installation token while it's valid."""
    github = FakeGitHub(routes())
    app = github.app()
    state = State()
    poll(app, state, "security-scan.yml", set())

    poll(app, state, "security-scan.yml", set())

    token_requests = [r for r in github.requests if r.url.path.endswith("/access_tokens")]
    assert_that(token_requests, has_length(1))


def test_token_failure():
    """Every source should be down when the app can't get a token."""
    github = FakeGitHub(routes(**{"GET /orgs/org/installation": httpx.Response(401)}))

    state = polled(github)

    assert_that(state.up, equal_to(dict.fromkeys(["code_scanning", "dependabot", "secret_scanning", "workflow_runs"], False)))


def test_app_jwt():
    """The app's JWT should be signed with its key and issued by its ID."""
    github = FakeGitHub({})

    token = github.app().app_jwt(2_000_000_000)

    claims = jwt.decode(token, private_key().public_key(), algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
    assert_that(claims, has_entries(iss="app", iat=1_999_999_940, exp=2_000_000_540))


def collected(state):
    registry = CollectorRegistry()
    registry.register(SecurityCollector(state))
    return generate_latest(registry).decode()


def test_collector_exports_state():
    """The collector should export the sources, alerts and scans of the state."""
    state = State(
        alerts={"dependabot": [Alert("org/repo", "dependabot", "2", "critical", "RCE", "https://github.com/org/repo/security/dependabot/2")]},
        expected=["org/repo"],
        scans={"org/repo": Scan("org/repo", "failure", "timed_out", 1798441800.0)},
        up={"dependabot": True},
        last_success={"dependabot": 1798441900.0},
    )

    metrics = collected(state)

    for line in [
        'github_security_source_up{source="dependabot"} 1.0',
        'github_security_source_up{source="workflow_runs"} 0.0',
        'github_security_source_last_success_timestamp_seconds{source="dependabot"} 1.7984419e+09',
        'github_security_alert_info{github_severity="critical",kind="dependabot",number="2",repository="org/repo",'
        'title="RCE",url="https://github.com/org/repo/security/dependabot/2"} 1.0',
        'github_security_scan_expected{repository="org/repo"} 1.0',
        'github_security_scan_status{conclusion="timed_out",repository="org/repo",status="failure"} 1.0',
        'github_security_scan_last_success_timestamp_seconds{repository="org/repo"} 1.7984418e+09',
    ]:
        assert_that(metrics, contains_string(line))


def test_collector_without_state():
    """The collector should export nothing without a state."""
    metrics = collected(None)

    assert_that(metrics, is_not(contains_string("github_")))


def test_report():
    """The report should give each source's state and alert count, each scan's status, and whether all are up."""
    state = State(
        alerts={"dependabot": [Alert("org/repo", "dependabot", "2", "critical", "RCE", "u")]},
        scans={"org/repo": Scan("org/repo", "missing")},
        up={"code_scanning": True, "dependabot": True, "secret_scanning": True, "workflow_runs": False},
    )

    lines, ok = report(state)

    assert_that(lines, contains_exactly(
        "code_scanning: up, 0 open alerts",
        "dependabot: up, 1 open alerts",
        "secret_scanning: up, 0 open alerts",
        "workflow_runs: DOWN",
        "org/repo: missing",
    ))
    assert_that(ok, equal_to(False))


@pytest.mark.parametrize("response, expected", [
    pytest.param(
        httpx.Response(403, json={"message": "Resource not accessible by integration"}),
        "403 for /orgs/org/dependabot/alerts: Resource not accessible by integration", id="message",
    ),
    pytest.param(httpx.Response(502, text="<html>"), "502 for /orgs/org/dependabot/alerts: Bad Gateway", id="no message"),
])
def test_describe_http_error(response, expected):
    """An HTTP error should be described with GitHub's message, else the status's reason."""
    github = FakeGitHub(routes(**{"GET /orgs/org/dependabot/alerts": response}))

    with pytest.raises(httpx.HTTPStatusError) as e:
        github.app().get_all("/orgs/org/dependabot/alerts")

    assert_that(describe(e.value), equal_to(expected))
