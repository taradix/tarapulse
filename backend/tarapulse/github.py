"""Exports a GitHub organization's open security alerts and security-scan runs to Prometheus.

Polls GitHub as a GitHub App installed on the organization, with read access
to code scanning, Dependabot and secret scanning alerts, actions and metadata.
Prometheus scrapes the last poll, so scrapes never reach GitHub.

Each source, the three kinds of alerts and the workflow runs, is collected on
its own. A source that fails keeps its last good results and reports itself
down, so a failure never reads as resolved findings; the alert rules hold
their alerts while a source is down.
"""

import logging
import os
import sys
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime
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

# The conclusions of a run that scanned and failed; the others, like
# cancelled or skipped, scanned nothing, so they count as incomplete.
FAILED_CONCLUSIONS = {"failure", "timed_out", "startup_failure"}
INCOMPLETE_CONCLUSIONS = {"cancelled", "skipped", "neutral", "action_required", "stale"}

# Errors of a collection, after which its source keeps its last good results.
POLL_ERRORS = (httpx.HTTPError, KeyError, TypeError, ValueError, jwt.PyJWTError)

WORKFLOW_RUNS = "workflow_runs"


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

    Its status is success, failure or incomplete, after the conclusion of its
    last completed run; never_completed without one; missing without the
    workflow; inaccessible outside the app's installation; or unknown before
    GitHub could tell.
    """

    repository: str
    status: str
    conclusion: str = ""
    last_success: float | None = None


@define
class State:
    """The last good results of each source, and whether its last collection succeeded."""

    alerts: dict[str, list[Alert]] = field(factory=dict)
    expected: list[str] = field(factory=list)
    scans: dict[str, Scan] = field(factory=dict)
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


def conclusion_status(conclusion: str) -> str:
    if conclusion == "success":
        return "success"
    if conclusion in FAILED_CONCLUSIONS:
        return "failure"
    if conclusion in INCOMPLETE_CONCLUSIONS:
        return "incomplete"
    return "unknown"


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

SOURCES = [*ALERT_SOURCES, WORKFLOW_RUNS]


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

    def get_all(self, url: str, params: dict[str, Any] | None = None, key: str | None = None) -> list[dict[str, Any]]:
        """Every item of a listing, following its next links, from the `key` of each page when given."""
        items: list[dict[str, Any]] = []
        next_url: str | None = url
        next_params: dict[str, Any] | None = {"per_page": 100, **(params or {})}
        while next_url:
            response = self.request("GET", next_url, params=next_params)
            page = response.json()
            items.extend(page[key] if key else page)
            next_url = response.links.get("next", {}).get("url")
            next_params = None
        return items


def repository_scan(github: GitHubApp, repo: dict[str, Any], workflow: str) -> Scan:
    """The scan of a repository the app can access, from the runs of `workflow` on its default branch."""
    name = repo["full_name"]
    url = f"/repos/{name}/actions/workflows/{workflow}/runs"
    params = {"branch": repo["default_branch"], "per_page": 1}
    try:
        runs = github.request("GET", url, params={**params, "status": "completed"}).json()["workflow_runs"]
    except httpx.HTTPStatusError as e:
        if e.response.status_code == httpx.codes.NOT_FOUND:
            return Scan(name, "missing")
        raise
    if not runs:
        return Scan(name, "never_completed")

    conclusion = runs[0]["conclusion"] or ""
    if conclusion != "success":
        runs = github.request("GET", url, params={**params, "status": "success"}).json()["workflow_runs"]
    last_success = timestamp(runs[0]["updated_at"]) if runs else None
    return Scan(name, conclusion_status(conclusion), conclusion, last_success)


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


def poll_scans(github: GitHubApp, state: State, workflow: str, excluded: set[str]) -> None:
    """The scans of the organization's unarchived repositories, except the `excluded` names.

    A repository whose runs fail to load keeps its last scan, or unknown, and
    leaves the source down.
    """
    try:
        repos = github.get_all(f"/orgs/{github.org}/repos", {"type": "all"})
        accessible = {r["full_name"] for r in github.get_all("/installation/repositories", key="repositories")}
    except POLL_ERRORS as e:
        logger.warning("Failed to list the repositories, keeping the last scans: %(error)s", {"error": describe(e)})
        state.up[WORKFLOW_RUNS] = False
        return

    expected = [r for r in repos if not r["archived"] and r["name"] not in excluded]
    scans = {}
    up = True
    for repo in expected:
        name = repo["full_name"]
        if name not in accessible:
            scans[name] = Scan(name, "inaccessible")
            continue
        try:
            scans[name] = repository_scan(github, repo, workflow)
        except POLL_ERRORS as e:
            logger.warning("Failed to collect the scan of %(name)s, keeping its last one: %(error)s", {"name": name, "error": describe(e)})
            scans[name] = state.scans.get(name, Scan(name, "unknown"))
            up = False

    state.expected = [r["full_name"] for r in expected]
    state.scans = scans
    if up:
        state.succeeded(WORKFLOW_RUNS)
    else:
        state.up[WORKFLOW_RUNS] = False


def poll(github: GitHubApp, state: State, workflow: str, excluded: set[str]) -> None:
    poll_alerts(github, state)
    poll_scans(github, state, workflow, excluded)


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
            labels=["repository", "status", "conclusion"],
        )
        scan_success = GaugeMetricFamily(
            "github_security_scan_last_success_timestamp_seconds", "When the last successful security scan ended.",
            labels=["repository"],
        )
        for s in list(state.scans.values()):
            status.add_metric([s.repository, s.status, s.conclusion], 1)
            if s.last_success is not None:
                scan_success.add_metric([s.repository], s.last_success)
        yield status
        yield scan_success


def report(state: State) -> tuple[list[str], bool]:
    """Lines describing what a poll collected, without titles or secrets, and whether it's complete.

    Complete means every source succeeded and the app can access every
    expected repository. An inaccessible one leaves its source up, since the
    others still update, and SecurityScanStale alerts on it.
    """
    lines = [
        f"{source}: {'up' if state.up.get(source) else 'DOWN'}"
        + (f", {len(state.alerts.get(source, []))} open alerts" if source in ALERT_SOURCES else "")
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
    workflow = os.environ.get("GITHUB_SECURITY_WORKFLOW", "security-scan.yml")
    excluded = {name.strip() for name in os.environ.get("GITHUB_SECURITY_EXCLUDED", "").split(",") if name.strip()}
    state = State()

    if check:
        poll(github, state, workflow, excluded)
        lines, ok = report(state)
        print("\n".join(lines))
        sys.exit(0 if ok else 1)

    REGISTRY.register(SecurityCollector(state))
    start_http_server(int(os.environ.get("PORT", "80")))
    interval = float(os.environ.get("GITHUB_POLL_INTERVAL", "300"))
    while True:
        poll(github, state, workflow, excluded)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    main(sys.argv[1:])
