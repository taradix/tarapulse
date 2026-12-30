"""Exports a GitHub organization's open security alerts and security-scan runs to Prometheus.

Polls GitHub as a GitHub App installed on the organization, with read access
to code scanning, Dependabot and secret scanning alerts, actions and metadata.
Prometheus scrapes the last poll, so scrapes never reach GitHub.
"""

import logging
import os
import threading
import time
from collections.abc import Iterator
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

    repository: str
    timestamp: float
    success: bool


@define(frozen=True)
class Snapshot:

    alerts: list[Alert]
    scans: list[Scan]
    timestamp: float


def timestamp(value: str) -> float:
    """Seconds since the epoch of a GitHub timestamp."""
    return datetime.fromisoformat(value).timestamp()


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


def poll(github: GitHubApp, workflow: str) -> Snapshot:
    """The organization's open alerts, and the last completed run of `workflow` on each repository's default branch."""
    org = github.org
    alerts = [
        *(code_scanning_alert(a) for a in github.get_all(f"/orgs/{org}/code-scanning/alerts", {"state": "open"})),
        *(dependabot_alert(a) for a in github.get_all(f"/orgs/{org}/dependabot/alerts", {"state": "open"})),
        *(secret_scanning_alert(a) for a in github.get_all(
            f"/orgs/{org}/secret-scanning/alerts", {"state": "open", "hide_secret": "true"},
        )),
    ]

    scans = []
    for repo in github.get_all("/installation/repositories", key="repositories"):
        if repo["archived"]:
            continue
        try:
            response = github.request(
                "GET", f"/repos/{repo['full_name']}/actions/workflows/{workflow}/runs",
                params={"branch": repo["default_branch"], "status": "completed", "per_page": 1},
            )
        except httpx.HTTPStatusError as e:
            if e.response.status_code == httpx.codes.NOT_FOUND:
                continue
            raise
        for run in response.json()["workflow_runs"]:
            scans.append(Scan(repo["full_name"], timestamp(run["updated_at"]), run["conclusion"] == "success"))

    return Snapshot(alerts, scans, time.time())


class SecurityCollector(Collector):
    """Metrics of the last snapshot, none before the first."""

    def __init__(self) -> None:
        self.snapshot: Snapshot | None = None

    def collect(self) -> Iterator[GaugeMetricFamily]:
        snapshot = self.snapshot
        if snapshot is None:
            return

        alerts = GaugeMetricFamily(
            "github_security_alert_open", "Open security alert on GitHub, 1 per alert.",
            labels=["repository", "kind", "number", "github_severity", "title", "url"],
        )
        for a in snapshot.alerts:
            alerts.add_metric([a.repository, a.kind, a.number, a.severity, a.title, a.url], 1)
        yield alerts

        last_run = GaugeMetricFamily(
            "github_security_scan_last_run_timestamp_seconds", "When the last completed security scan ended.",
            labels=["repository"],
        )
        success = GaugeMetricFamily(
            "github_security_scan_last_run_success", "Whether the last completed security scan succeeded.",
            labels=["repository"],
        )
        for s in snapshot.scans:
            last_run.add_metric([s.repository], s.timestamp)
            success.add_metric([s.repository], float(s.success))
        yield last_run
        yield success

        yield GaugeMetricFamily(
            "github_security_last_poll_timestamp_seconds", "When GitHub was last polled successfully.",
            value=snapshot.timestamp,
        )


def main() -> None:  # pragma: no cover
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    collector = SecurityCollector()
    REGISTRY.register(collector)
    start_http_server(int(os.environ.get("PORT", "80")))

    app_id = os.environ.get("GITHUB_APP_ID", "")
    if not app_id:
        logger.warning("GITHUB_APP_ID is unset, so nothing is exported")
        threading.Event().wait()

    # The start time until a poll succeeds, so GitHubPollStale fires when none does.
    collector.snapshot = Snapshot([], [], time.time())
    with open(os.environ["GITHUB_APP_PRIVATE_KEY_FILE"]) as f:
        private_key = f.read()
    http_client = httpx.Client(
        base_url=GITHUB_API_URL,
        timeout=httpx.Timeout(30.0),
        headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
    )
    github = GitHubApp(app_id, private_key, os.environ["GITHUB_ORG"], http_client)
    workflow = os.environ.get("GITHUB_SECURITY_WORKFLOW", "security-scan.yml")
    interval = float(os.environ.get("GITHUB_POLL_INTERVAL", "300"))
    while True:
        try:
            collector.snapshot = poll(github, workflow)
        except (httpx.HTTPError, KeyError, TypeError, ValueError, jwt.PyJWTError) as e:
            logger.warning("Failed to poll GitHub: %r", e)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    main()
