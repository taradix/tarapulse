"""Exports a GitHub organization's open security alerts, code scanning uploads, pull requests and failed workflows to Prometheus.

Polls GitHub as a GitHub App installed on the organization, with read access
to actions, code scanning, Dependabot and secret scanning alerts, pull
requests and metadata. Prometheus scrapes the last poll, so scrapes never reach GitHub.

Each source, the three kinds of alerts, the code scanning analyses, the
pull requests and the workflow runs, is collected on its own. A source that fails keeps its last good results and
reports itself down, so a failure never reads as resolved findings; the alert
rules hold their alerts while a source is down.
"""

import logging
import os
import sys
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime
from itertools import chain, takewhile
from typing import Any

import httpx
import jwt
from attrs import define, field
from prometheus_client import REGISTRY, start_http_server
from prometheus_client.core import GaugeMetricFamily
from prometheus_client.registry import Collector

logger = logging.getLogger(__name__)

GITHUB_API_URL = "https://api.github.com"

# The SARIF levels GitHub keeps when a tool, like zizmor, gives no security
# severity, mapped the way zizmor maps its severities to them.
LEVEL_SEVERITIES = {"error": "high", "warning": "medium", "note": "low"}

# Errors of a collection, after which its source keeps its last good results.
POLL_ERRORS = (httpx.HTTPError, KeyError, TypeError, ValueError, jwt.PyJWTError)

ANALYSES = "code_scanning_analyses"
PULL_REQUESTS = "pull_requests"
WORKFLOW_RUNS = "workflow_runs"

# Conclusions of a failed run. A cancelled or skipped run, like one a newer
# run superseded, leaves the workflow at its previous run's conclusion.
FAILED_CONCLUSIONS = {"failure", "timed_out", "startup_failure"}
IGNORED_CONCLUSIONS = {"cancelled", "skipped"}

# How far back a repository's uploads count, so a category without one for
# this long, like the scan of a removed image, no longer holds it stale.
ANALYSES_WINDOW = 30 * 86400

# CodeQL's default setup analyzes a language only when it changes, and
# weekly, so its uploads don't tell whether the security scan runs.
IGNORED_TOOLS = {"CodeQL"}


@define(frozen=True)
class Alert:

    repository: str
    kind: str
    number: str
    severity: str
    title: str
    url: str


@define(frozen=True)
class Scan:
    """The security scan of a repository.

    Its status is uploaded with code scanning analyses on the default branch;
    missing without any; inaccessible outside the app's installation; or
    unknown before GitHub could tell. Its last success is the oldest of each
    category's last upload, so it goes stale once any category stops, like
    the scan of an image that fails.
    """

    repository: str
    status: str
    last_success: float | None = None


@define(frozen=True)
class PullRequest:

    repository: str
    number: str
    title: str
    created: float


@define(frozen=True)
class WorkflowRun:

    repository: str
    workflow: str
    url: str


@define
class State:
    """The last good results of each source, and whether its last collection succeeded."""

    alerts: dict[str, list[Alert]] = field(factory=dict)
    expected: list[str] = field(factory=list)
    scans: dict[str, Scan] = field(factory=dict)
    pull_requests: list[PullRequest] = field(factory=list)
    failed_runs: list[WorkflowRun] = field(factory=list)
    up: dict[str, bool] = field(factory=dict)
    last_success: dict[str, float] = field(factory=dict)

    def succeeded(self, source: str) -> None:
        self.up[source] = True
        self.last_success[source] = time.time()


def timestamp(value: str) -> float:
    """Seconds since the epoch of a GitHub timestamp."""
    return datetime.fromisoformat(value).timestamp()


def describe(error: Exception) -> str:
    """The error, with GitHub's message when it gave one, like the permission a 403 lacks."""
    if isinstance(error, httpx.HTTPStatusError):
        try:
            data = error.response.json()
        except ValueError:
            data = None
        message = data.get("message") if isinstance(data, dict) else None
        return f"{error.response.status_code} for {error.request.url.path}: {message or error.response.reason_phrase}"
    return repr(error)


def code_scanning_alert(data: dict[str, Any]) -> Alert:
    rule = data["rule"]
    severity = rule.get("security_severity_level") or LEVEL_SEVERITIES.get(rule.get("severity"), "unknown")
    return Alert(
        data["repository"]["full_name"], "code_scanning", str(data["number"]),
        severity, rule.get("description") or rule["id"], data["html_url"],
    )


def dependabot_alert(data: dict[str, Any]) -> Alert:
    advisory = data["security_advisory"]
    return Alert(
        data["repository"]["full_name"], "dependabot", str(data["number"]),
        advisory["severity"], advisory["summary"], data["html_url"],
    )


def secret_scanning_alert(data: dict[str, Any]) -> Alert:
    """Secret scanning alerts have no severity; the title is the secret's type, never its value."""
    return Alert(
        data["repository"]["full_name"], "secret_scanning", str(data["number"]),
        "unknown", data["secret_type_display_name"], data["html_url"],
    )


# Each alert source's listing under /orgs/<org>, its parameters and its parser.
ALERT_SOURCES: dict[str, tuple[str, dict[str, str], Callable[[dict[str, Any]], Alert]]] = {
    "code_scanning": ("code-scanning/alerts", {}, code_scanning_alert),
    "dependabot": ("dependabot/alerts", {}, dependabot_alert),
    "secret_scanning": ("secret-scanning/alerts", {"hide_secret": "true"}, secret_scanning_alert),
}

SOURCES = [*ALERT_SOURCES, ANALYSES, PULL_REQUESTS, WORKFLOW_RUNS]


@define
class GitHubApp:

    app_id: str
    private_key: str
    org: str
    http_client: httpx.Client
    _token: str = field(default="", init=False)
    _token_expiry: float = field(default=0.0, init=False)

    def app_jwt(self, now: float) -> str:
        """JWT authenticating as the app, backdated for clock drift, for 9 of GitHub's 10 allowed minutes."""
        payload = {"iat": int(now) - 60, "exp": int(now) + 540, "iss": self.app_id}
        return jwt.encode(payload, self.private_key, algorithm="RS256")

    def token(self) -> str:
        """Installation token of the app on the organization, renewed 5 minutes before it expires."""
        now = time.time()
        if now >= self._token_expiry:
            headers = {"Authorization": f"Bearer {self.app_jwt(now)}"}
            installation = self.request("GET", f"/orgs/{self.org}/installation", headers=headers).json()
            data = self.request("POST", f"/app/installations/{installation['id']}/access_tokens", headers=headers).json()
            self._token = data["token"]
            self._token_expiry = timestamp(data["expires_at"]) - 300
        return self._token

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Request GitHub, with the installation token unless headers are given.

        :raises httpx.HTTPError: when GitHub fails or refuses.
        """
        if "headers" not in kwargs:
            kwargs["headers"] = {"Authorization": f"Bearer {self.token()}"}
        response = self.http_client.request(method, url, **kwargs)
        response.raise_for_status()
        return response

    def pages(self, url: str, params: dict[str, Any] | None = None, key: str | None = None) -> Iterator[list[dict[str, Any]]]:
        """The items of each page of a listing, following its next links, from the `key` of each page when given."""
        next_url: str | None = url
        next_params: dict[str, Any] | None = {"per_page": 100, **(params or {})}
        while next_url:
            response = self.request("GET", next_url, params=next_params)
            page = response.json()
            yield page[key] if key else page
            next_url = response.links.get("next", {}).get("url")
            next_params = None

    def get_all(self, url: str, params: dict[str, Any] | None = None, key: str | None = None) -> list[dict[str, Any]]:
        """Every item of a listing."""
        return list(chain.from_iterable(self.pages(url, params, key)))


def repository_scan(github: GitHubApp, repo: dict[str, Any], since: float) -> Scan:
    """The scan of a repository the app can access, from its uploads on the default branch since `since`."""
    name = repo["full_name"]
    url = f"/repos/{name}/code-scanning/analyses"
    params = {"ref": f"refs/heads/{repo['default_branch']}", "sort": "created", "direction": "desc"}
    last_uploads: dict[str, float] = {}
    try:
        analyses = takewhile(lambda a: timestamp(a["created_at"]) >= since, chain.from_iterable(github.pages(url, params)))
        for analysis in analyses:
            if analysis["tool"]["name"] not in IGNORED_TOOLS:
                last_uploads.setdefault(analysis["category"], timestamp(analysis["created_at"]))
    except httpx.HTTPStatusError as e:
        if e.response.status_code != httpx.codes.NOT_FOUND:
            raise
    if not last_uploads:
        return Scan(name, "missing")
    return Scan(name, "uploaded", min(last_uploads.values()))


def poll_alerts(github: GitHubApp, state: State) -> None:
    for source, (path, params, parse) in ALERT_SOURCES.items():
        try:
            alerts = [parse(a) for a in github.get_all(f"/orgs/{github.org}/{path}", {"state": "open", **params})]
        except POLL_ERRORS as e:
            logger.warning("Failed to collect %(source)s, keeping its last results: %(error)s", {"source": source, "error": describe(e)})
            state.up[source] = False
            continue
        state.alerts[source] = alerts
        state.succeeded(source)


def poll_scans(github: GitHubApp, state: State, excluded: set[str]) -> None:
    """The scans of the organization's unarchived repositories, except the `excluded` names.

    A repository whose analyses fail to load keeps its last scan, or unknown, and
    leaves the source down.
    """
    try:
        repos = github.get_all(f"/orgs/{github.org}/repos", {"type": "all"})
        accessible = {r["full_name"] for r in github.get_all("/installation/repositories", key="repositories")}
    except POLL_ERRORS as e:
        logger.warning("Failed to list the repositories, keeping the last scans: %(error)s", {"error": describe(e)})
        state.up[ANALYSES] = False
        return

    expected = [r for r in repos if not r["archived"] and r["name"] not in excluded]
    since = time.time() - ANALYSES_WINDOW
    scans = {}
    up = True
    for repo in expected:
        name = repo["full_name"]
        if name not in accessible:
            scans[name] = Scan(name, "inaccessible")
            continue
        try:
            scans[name] = repository_scan(github, repo, since)
        except POLL_ERRORS as e:
            logger.warning("Failed to collect the scan of %(name)s, keeping its last one: %(error)s", {"name": name, "error": describe(e)})
            scans[name] = state.scans.get(name, Scan(name, "unknown"))
            up = False

    state.expected = [r["full_name"] for r in expected]
    state.scans = scans
    if up:
        state.succeeded(ANALYSES)
    else:
        state.up[ANALYSES] = False


def poll_pull_requests(github: GitHubApp, state: State) -> None:
    """The open pull requests of the installation's unarchived repositories.

    Lists each repository, rather than searching, so a missing permission
    fails the source instead of leaving out its pull requests.
    """
    try:
        repos = github.get_all("/installation/repositories", key="repositories")
        pull_requests = [
            PullRequest(r["full_name"], str(p["number"]), p["title"], timestamp(p["created_at"]))
            for r in repos if not r["archived"]
            for p in github.get_all(f"/repos/{r['full_name']}/pulls", {"state": "open"})
        ]
    except POLL_ERRORS as e:
        logger.warning("Failed to collect the pull requests, keeping the last ones: %(error)s", {"error": describe(e)})
        state.up[PULL_REQUESTS] = False
        return
    state.pull_requests = pull_requests
    state.succeeded(PULL_REQUESTS)


def failed_runs(github: GitHubApp, repo: dict[str, Any]) -> list[WorkflowRun]:
    """The workflows of a repository whose last run on the default branch failed, excluding pull requests' runs.

    shortcut: reads only the last 100 completed runs, so a workflow that last ran before them is left out;
    page through them if a repository runs more often than its rarest workflow.
    """
    name = repo["full_name"]
    params = {"branch": repo["default_branch"], "status": "completed", "per_page": 100}
    runs = github.request("GET", f"/repos/{name}/actions/runs", params=params).json()["workflow_runs"]
    last: dict[int, dict[str, Any]] = {}
    for run in runs:
        # A fork's pull request from its own default branch has the same branch.
        if not run["event"].startswith("pull_request") and run["conclusion"] not in IGNORED_CONCLUSIONS:
            last.setdefault(run["workflow_id"], run)
    return [WorkflowRun(name, run["name"], run["html_url"]) for run in last.values() if run["conclusion"] in FAILED_CONCLUSIONS]


def poll_workflow_runs(github: GitHubApp, state: State) -> None:
    """The workflows whose last run failed on the default branch of the installation's unarchived repositories."""
    try:
        repos = github.get_all("/installation/repositories", key="repositories")
        runs = [run for r in repos if not r["archived"] for run in failed_runs(github, r)]
    except POLL_ERRORS as e:
        logger.warning("Failed to collect the workflow runs, keeping the last ones: %(error)s", {"error": describe(e)})
        state.up[WORKFLOW_RUNS] = False
        return
    state.failed_runs = runs
    state.succeeded(WORKFLOW_RUNS)


def poll(github: GitHubApp, state: State, excluded: set[str]) -> None:
    poll_alerts(github, state)
    poll_scans(github, state, excluded)
    poll_pull_requests(github, state)
    poll_workflow_runs(github, state)


class SecurityCollector(Collector):
    """Metrics of the state, none without one.

    Scrapes run in another thread than polls, so it iterates over copies.
    """

    def __init__(self, state: State | None = None) -> None:
        self.state = state

    def collect(self) -> Iterator[GaugeMetricFamily]:
        state = self.state
        if state is None:
            return

        up = GaugeMetricFamily(
            "github_security_source_up", "Whether the last collection of the source succeeded.", labels=["source"],
        )
        last_success = GaugeMetricFamily(
            "github_security_source_last_success_timestamp_seconds", "When the source was last collected.",
            labels=["source"],
        )
        for source in SOURCES:
            up.add_metric([source], float(state.up.get(source, False)))
            if (success := state.last_success.get(source)) is not None:
                last_success.add_metric([source], success)
        yield up
        yield last_success

        alerts = GaugeMetricFamily(
            "github_security_alert_info", "Open security alert on GitHub, 1 per alert.",
            labels=["repository", "kind", "number", "github_severity", "title", "url"],
        )
        for source_alerts in list(state.alerts.values()):
            for a in source_alerts:
                alerts.add_metric([a.repository, a.kind, a.number, a.severity, a.title, a.url], 1)
        yield alerts

        expected = GaugeMetricFamily(
            "github_security_scan_expected", "Repository expected to run the security scan.", labels=["repository"],
        )
        for name in state.expected:
            expected.add_metric([name], 1)
        yield expected

        status = GaugeMetricFamily(
            "github_security_scan_status", "Status of the repository's security scan, 1 per repository.",
            labels=["repository", "status"],
        )
        scan_success = GaugeMetricFamily(
            "github_security_scan_last_success_timestamp_seconds", "The oldest of each code scanning category's last upload.",
            labels=["repository"],
        )
        for s in list(state.scans.values()):
            status.add_metric([s.repository, s.status], 1)
            if s.last_success is not None:
                scan_success.add_metric([s.repository], s.last_success)
        yield status
        yield scan_success
        yield from self.collect_reviews(state)

    def collect_reviews(self, state: State) -> Iterator[GaugeMetricFamily]:
        """Metrics of what waits for review: the open pull requests and the failed workflows."""
        pull_requests = GaugeMetricFamily(
            "github_pull_request_created_timestamp_seconds", "When the open pull request was created.",
            labels=["repository", "number", "title"],
        )
        for p in list(state.pull_requests):
            pull_requests.add_metric([p.repository, p.number, p.title], p.created)
        yield pull_requests

        failed = GaugeMetricFamily(
            "github_workflow_run_failed", "Workflow whose last run on the default branch failed, 1 per workflow.",
            labels=["repository", "workflow", "url"],
        )
        for w in list(state.failed_runs):
            failed.add_metric([w.repository, w.workflow, w.url], 1)
        yield failed


def report(state: State) -> tuple[list[str], bool]:
    """Lines describing what a poll collected, without titles or secrets, and whether it's complete.

    Complete means every source succeeded and the app can access every
    expected repository. An inaccessible one leaves its source up, since the
    others still update, and SecurityScanStale alerts on it.
    """
    lines = [
        f"{source}: {'up' if state.up.get(source) else 'DOWN'}"
        + (f", {len(state.alerts.get(source, []))} open alerts" if source in ALERT_SOURCES else "")
        + (f", {len(state.pull_requests)} open pull requests" if source == PULL_REQUESTS else "")
        + (f", {len(state.failed_runs)} failed workflows" if source == WORKFLOW_RUNS else "")
        for source in SOURCES
    ]
    lines += [f"{s.repository}: {s.status}" for s in sorted(state.scans.values(), key=lambda s: s.repository)]
    inaccessible = [s for s in state.scans.values() if s.status == "inaccessible"]
    if inaccessible:
        lines.append(f"{len(inaccessible)} expected repositories are outside the app's installation")
    return lines, all(state.up.get(source) for source in SOURCES) and not inaccessible


def main(argv: list[str]) -> None:  # pragma: no cover
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    check = argv == ["--check"]

    app_id = os.environ.get("GITHUB_APP_ID", "")
    if not app_id:
        if check:
            sys.exit("GITHUB_APP_ID is unset")
        logger.warning("GITHUB_APP_ID is unset, so nothing is exported")
        start_http_server(int(os.environ.get("PORT", "80")))
        threading.Event().wait()

    with open(os.environ["GITHUB_APP_PRIVATE_KEY_FILE"]) as f:
        private_key = f.read()
    http_client = httpx.Client(
        base_url=GITHUB_API_URL,
        timeout=httpx.Timeout(30.0),
        headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
    )
    github = GitHubApp(app_id, private_key, os.environ["GITHUB_ORG"], http_client)
    excluded = {name.strip() for name in os.environ.get("GITHUB_SECURITY_EXCLUDED", "").split(",") if name.strip()}
    state = State()

    if check:
        poll(github, state, excluded)
        lines, ok = report(state)
        print("\n".join(lines))
        sys.exit(0 if ok else 1)

    REGISTRY.register(SecurityCollector(state))
    start_http_server(int(os.environ.get("PORT", "80")))
    interval = float(os.environ.get("GITHUB_POLL_INTERVAL", "300"))
    while True:
        poll(github, state, excluded)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    main(sys.argv[1:])
