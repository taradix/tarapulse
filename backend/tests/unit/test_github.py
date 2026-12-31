"""Unit tests for the github module."""

import time
from datetime import UTC, datetime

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
    PullRequest,
    Scan,
    SecurityCollector,
    State,
    WorkflowRun,
    code_scanning_alert,
    describe,
    poll,
    report,
)
from tarapulse.testing.github import FakeGitHub, private_key

REPOSITORY = {"full_name": "org/repo"}
ANALYSES_URL = "GET /repos/org/repo/code-scanning/analyses"
PULLS_URL = "GET /repos/org/repo/pulls"
RUNS_URL = "GET /repos/org/repo/actions/runs"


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
        PULLS_URL: httpx.Response(200, json=[]),
        RUNS_URL: httpx.Response(200, json={"workflow_runs": []}),
        **overrides,
    }


def analyses_routes(repos, analyses):
    """Routes with `repos`, all installed, and `analyses`, a handler or a response of org/repo's analyses."""
    return routes(**{
        "GET /orgs/org/repos": httpx.Response(200, json=repos),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": repos}),
        ANALYSES_URL: analyses,
    })


def days_ago(days):
    """GitHub timestamp of `days` ago, and its seconds since the epoch."""
    value = datetime.fromtimestamp(int(time.time() - days * 86400), UTC).isoformat().replace("+00:00", "Z")
    return value, datetime.fromisoformat(value).timestamp()


def analysis(category, created_at, tool="zizmor"):
    return {"category": category, "created_at": created_at, "tool": {"name": tool}}


def polled(github, state=None, excluded=frozenset()):
    state = state or State()
    poll(github.app(), state, set(excluded))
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


def test_poll_scan_oldest_last_upload():
    """A scan's last success should be the oldest of each category's last upload."""
    (zizmor, _), (old_zizmor, _), (trivy, trivy_at) = days_ago(1), days_ago(10), days_ago(9)
    github = FakeGitHub(analyses_routes([repo()], httpx.Response(200, json=[
        analysis("zizmor", zizmor), analysis("zizmor", old_zizmor), analysis("security-scan/trivy/nginx", trivy),
    ])))

    state = polled(github)

    assert_that(state.scans, equal_to({"org/repo": Scan("org/repo", "uploaded", trivy_at)}))


def test_poll_scan_default_branch():
    """Polling should ask for the uploads of the default branch, newest first."""
    github = FakeGitHub(analyses_routes([repo()], httpx.Response(200, json=[])))

    polled(github)

    [request] = [r for r in github.requests if r.url.path == "/repos/org/repo/code-scanning/analyses"]
    assert_that(dict(request.url.params), has_entries(ref="refs/heads/main", sort="created", direction="desc"))


def test_poll_scan_ignores_old_uploads():
    """Uploads over 30 days old should be ignored, without loading their next pages."""
    (recent, recent_at), (old, _) = days_ago(1), days_ago(31)
    next_link = {"Link": '<https://api.github.com/repos/org/repo/code-scanning/analyses?page=2>; rel="next"'}
    github = FakeGitHub(analyses_routes([repo()], httpx.Response(200, json=[
        analysis("zizmor", recent), analysis("security-scan/trivy/removed", old),
    ], headers=next_link)))

    state = polled(github)

    assert_that(state.scans["org/repo"].last_success, equal_to(recent_at))
    assert_that([r for r in github.requests if r.url.params.get("page") == "2"], has_length(0))


def test_poll_scan_ignores_codeql():
    """CodeQL's uploads should be ignored, since they aren't the security scan's."""
    (recent, recent_at), (old, _) = days_ago(1), days_ago(9)
    github = FakeGitHub(analyses_routes([repo()], httpx.Response(200, json=[
        analysis("zizmor", recent), analysis("/language:python", old, "CodeQL"),
    ])))

    state = polled(github)

    assert_that(state.scans["org/repo"].last_success, equal_to(recent_at))


@pytest.mark.parametrize("analyses", [
    pytest.param(httpx.Response(200, json=[]), id="none"),
    pytest.param(httpx.Response(200, json=[analysis("zizmor", days_ago(31)[0])]), id="old"),
    pytest.param(httpx.Response(404), id="not found"),
])
def test_poll_scan_missing(analyses):
    """A repository without recent uploads should be missing."""
    github = FakeGitHub(analyses_routes([repo()], analyses))

    state = polled(github)

    assert_that(state.scans, equal_to({"org/repo": Scan("org/repo", "missing")}))


def test_poll_scan_inaccessible():
    """A repository outside the app's installation should be inaccessible, while the installed ones update."""
    github = FakeGitHub(routes(**{
        "GET /orgs/org/repos": httpx.Response(200, json=[repo(), repo("outside")]),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [repo()]}),
        ANALYSES_URL: httpx.Response(200, json=[]),
    }))

    state = polled(github)

    assert_that(state.scans, equal_to({
        "org/repo": Scan("org/repo", "missing"),
        "org/outside": Scan("org/outside", "inaccessible"),
    }))
    assert_that(state.up, has_entries(code_scanning_analyses=True))


@pytest.mark.parametrize("excluded, complete", [
    pytest.param(set(), False, id="expected"),
    pytest.param({"outside"}, True, id="excluded"),
])
def test_report_inaccessible(excluded, complete):
    """The report should be incomplete for an inaccessible expected repository, but not an excluded one."""
    github = FakeGitHub(routes(**{
        "GET /orgs/org/repos": httpx.Response(200, json=[repo(), repo("outside")]),
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [repo()]}),
        ANALYSES_URL: httpx.Response(200, json=[]),
    }))
    state = polled(github, excluded=excluded)

    _, ok = report(state)

    assert_that(ok, equal_to(complete))


def test_poll_expected_repositories():
    """The expected repositories should be the unarchived ones that aren't excluded."""
    repos = [repo("repo"), repo("old", archived=True), repo("fork")]
    github = FakeGitHub(analyses_routes(repos, httpx.Response(404)))

    state = polled(github, excluded={"fork"})

    assert_that(state.expected, contains_exactly("org/repo"))
    assert_that(list(state.scans), contains_exactly("org/repo"))


def test_poll_scan_failure_keeps_last_scan():
    """A repository whose analyses fail should keep its last scan, while the source is down."""
    uploaded = httpx.Response(200, json=[analysis("zizmor", days_ago(1)[0])])
    state = polled(FakeGitHub(analyses_routes([repo()], uploaded)))

    polled(FakeGitHub(analyses_routes([repo()], httpx.Response(500))), state)

    assert_that(state.scans["org/repo"].status, equal_to("uploaded"))
    assert_that(state.up, has_entries(code_scanning_analyses=False))


def test_poll_scan_failure_before_success():
    """A repository whose analyses never loaded should be unknown."""
    github = FakeGitHub(analyses_routes([repo()], httpx.Response(500)))

    state = polled(github)

    assert_that(state.scans, equal_to({"org/repo": Scan("org/repo", "unknown")}))


def test_poll_repository_listing_failure_keeps_last_scans():
    """Failing to list the repositories should keep the last scans and expected repositories."""
    state = polled(FakeGitHub(analyses_routes([repo()], httpx.Response(200, json=[]))))

    polled(FakeGitHub(routes(**{"GET /orgs/org/repos": httpx.Response(500)})), state)

    assert_that(state.expected, contains_exactly("org/repo"))
    assert_that(state.scans, equal_to({"org/repo": Scan("org/repo", "missing")}))
    assert_that(state.up, has_entries(code_scanning_analyses=False))


def test_poll_pull_requests():
    """Polling should list the open pull requests of the unarchived installed repositories."""
    created_at, created = days_ago(2)
    github = FakeGitHub(routes(**{
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [repo(), repo("old", archived=True)]}),
        PULLS_URL: httpx.Response(200, json=[{"number": 7, "title": "Upgrade Grafana", "created_at": created_at}]),
    }))

    state = polled(github)

    assert_that(state.pull_requests, contains_exactly(PullRequest("org/repo", "7", "Upgrade Grafana", created)))
    assert_that(state.up, has_entries(pull_requests=True))
    [request] = [r for r in github.requests if r.url.path == "/repos/org/repo/pulls"]
    assert_that(dict(request.url.params), has_entries(state="open"))


def test_poll_pull_requests_failure_keeps_last_ones():
    """Pull requests that fail to load, like without the permission, should keep the last ones, while the source is down."""
    installed = {"GET /installation/repositories": httpx.Response(200, json={"repositories": [repo()]})}
    opened = httpx.Response(200, json=[{"number": 7, "title": "T", "created_at": days_ago(2)[0]}])
    state = polled(FakeGitHub(routes(**installed, **{PULLS_URL: opened})))

    polled(FakeGitHub(routes(**installed, **{PULLS_URL: httpx.Response(403)})), state)

    assert_that([p.number for p in state.pull_requests], contains_exactly("7"))
    assert_that(state.up, has_entries(pull_requests=False))


def run(workflow_id, conclusion, event="push", number=1):
    return {
        "workflow_id": workflow_id, "name": f"workflow {workflow_id}", "event": event, "conclusion": conclusion,
        "html_url": f"https://github.com/org/repo/actions/runs/{number}",
    }


def test_poll_workflow_runs():
    """Polling should give the workflows whose last run on the default branch failed, past cancelled and pull requests' runs."""
    github = FakeGitHub(routes(**{
        "GET /installation/repositories": httpx.Response(200, json={"repositories": [repo(), repo("old", archived=True)]}),
        RUNS_URL: httpx.Response(200, json={"workflow_runs": [
            run(1, "cancelled", number=6),
            run(1, "success", event="pull_request", number=5),
            run(1, "failure", number=4),
            run(2, "success", number=3),
            run(2, "failure", number=2),
            run(3, "timed_out", event="schedule", number=1),
        ]}),
    }))

    state = polled(github)

    assert_that(state.failed_runs, contains_exactly(
        WorkflowRun("org/repo", "workflow 1", "https://github.com/org/repo/actions/runs/4"),
        WorkflowRun("org/repo", "workflow 3", "https://github.com/org/repo/actions/runs/1"),
    ))
    assert_that(state.up, has_entries(workflow_runs=True))
    [request] = [r for r in github.requests if r.url.path == "/repos/org/repo/actions/runs"]
    assert_that(dict(request.url.params), has_entries(branch="main", status="completed"))


def test_poll_workflow_runs_failure_keeps_last_ones():
    """Workflow runs that fail to load, like without the permission, should keep the last ones, while the source is down."""
    installed = {"GET /installation/repositories": httpx.Response(200, json={"repositories": [repo()]})}
    failed = httpx.Response(200, json={"workflow_runs": [run(1, "failure")]})
    state = polled(FakeGitHub(routes(**installed, **{RUNS_URL: failed})))

    polled(FakeGitHub(routes(**installed, **{RUNS_URL: httpx.Response(403)})), state)

    assert_that([w.workflow for w in state.failed_runs], contains_exactly("workflow 1"))
    assert_that(state.up, has_entries(workflow_runs=False))


def test_token_reused():
    """The app should request one installation token while it's valid."""
    github = FakeGitHub(routes())
    app = github.app()
    state = State()
    poll(app, state, set())

    poll(app, state, set())

    token_requests = [r for r in github.requests if r.url.path.endswith("/access_tokens")]
    assert_that(token_requests, has_length(1))


def test_token_failure():
    """Every source should be down when the app can't get a token."""
    github = FakeGitHub(routes(**{"GET /orgs/org/installation": httpx.Response(401)}))

    state = polled(github)

    assert_that(state.up, equal_to(dict.fromkeys(["code_scanning", "dependabot", "secret_scanning", "code_scanning_analyses", "pull_requests", "workflow_runs"], False)))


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
        scans={"org/repo": Scan("org/repo", "uploaded", 1798441800.0)},
        pull_requests=[PullRequest("org/repo", "7", "Upgrade Grafana", 1798441700.0)],
        failed_runs=[WorkflowRun("org/repo", "test", "https://github.com/org/repo/actions/runs/1")],
        up={"dependabot": True},
        last_success={"dependabot": 1798441900.0},
    )

    metrics = collected(state)

    for line in [
        'github_security_source_up{source="dependabot"} 1.0',
        'github_security_source_up{source="code_scanning_analyses"} 0.0',
        'github_security_source_last_success_timestamp_seconds{source="dependabot"} 1.7984419e+09',
        'github_security_alert_info{github_severity="critical",kind="dependabot",number="2",repository="org/repo",'
        'title="RCE",url="https://github.com/org/repo/security/dependabot/2"} 1.0',
        'github_security_scan_expected{repository="org/repo"} 1.0',
        'github_security_scan_status{repository="org/repo",status="uploaded"} 1.0',
        'github_security_scan_last_success_timestamp_seconds{repository="org/repo"} 1.7984418e+09',
        'github_pull_request_created_timestamp_seconds{number="7",repository="org/repo",title="Upgrade Grafana"} 1.7984417e+09',
        'github_workflow_run_failed{repository="org/repo",url="https://github.com/org/repo/actions/runs/1",workflow="test"} 1.0',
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
        pull_requests=[PullRequest("org/repo", "7", "T", 0.0)],
        up={
            "code_scanning": True, "dependabot": True, "secret_scanning": True, "code_scanning_analyses": False,
            "pull_requests": True, "workflow_runs": True,
        },
    )

    lines, ok = report(state)

    assert_that(lines, contains_exactly(
        "code_scanning: up, 0 open alerts",
        "dependabot: up, 1 open alerts",
        "secret_scanning: up, 0 open alerts",
        "code_scanning_analyses: DOWN",
        "pull_requests: up, 1 open pull requests",
        "workflow_runs: up, 0 failed workflows",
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
