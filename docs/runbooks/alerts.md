# tarapulse alerts

When: Telegram sends an alert, with a `runbook_url` that points to its
section below. Pages go to the page chat, warnings to the warn chat without a
sound, and security alerts to the security chat.

Before you start:

- `ssh bender` with sudo. tarapulse runs in `/srv/tarapulse`.
- Grafana at https://status.taram.ca/grafana, whose Explore view queries
  tarapulse's Prometheus. Prometheus and Alertmanager aren't published.

The labels in the message say where to look. `host` is the host that a
host's taraprobe scraped, `job` and `instance` are the scrape that failed,
and `cluster` is the project. A project's own alerts come as `ProjectAlert`.

To stop a known alert from repeating while you fix it, silence it on bender:

```sh
cd /srv/tarapulse && docker compose exec alertmanager amtool silence add \
  --alertmanager.url http://localhost:9093 --duration 2h --comment "<why>" alertname=<alert>
```

## Watchdog

Always firing, and never sent: Alertmanager drops it. taramx's gatus checks
that https://status.taram.ca/watchdog lists it, and pages "tarapulse can't
alert" when it doesn't. Then no other alert can reach you.

First checks, on bender:

```sh
cd /srv/tarapulse && docker compose ps prometheus alertmanager nginx
docker compose logs --since 1h prometheus alertmanager
```

Fix: start what's down with
`sudo -u deploy .bin/taracompose up --detach --wait`. If bender itself is
down, follow the [lost host runbook](https://github.com/taradix/.github/blob/main/docs/runbooks/lost-host.md).

## TargetDown

Prometheus couldn't scrape `job` on `instance` for 5m. The job tells whose
it is:

- `federate-taraprobe-<host>`: bender can't reach that host's taraprobe, so
  everything on the host is blind, including its projects' alerts. Check
  that the host is up, then `docker compose ps` in its `/srv/taraprobe`.
- `federate-<project>`, with a `host`: that host's taraprobe can't reach the
  project's Prometheus. Check `docker compose ps prometheus` in
  `/srv/<project>` on the host.
- `api`, `github`, `nginx` or `blackbox-*`, without a `host`: one of
  tarapulse's own services on bender.
- Any other job, with a `host`: an exporter that a project's Prometheus or
  the host's taraprobe scrapes. `docker compose ps` in `/srv/<project>`, or
  in `/srv/taraprobe` for `node` and `cadvisor`.

Fix: read the service's `docker compose logs`, fix the cause, and start it
again with `sudo -u deploy .bin/taracompose up --detach --wait`. If a deploy
broke it, see the [rollback runbook](https://github.com/taradix/.github/blob/main/docs/runbooks/rollback-deploy.md).

## DatabaseDown

The database exporter of `cluster` has been up for 5m but can't reach its
database: the project's database is down, or refuses the exporter's
credentials.

First checks, on the project's host:

```sh
cd /srv/<cluster> && docker compose ps
docker compose logs --since 1h <database service> <exporter service>
```

Fix: a database that keeps restarting usually says why in its logs, such as
a full disk (see NodeFilesystemLowSpace) or a failed upgrade. If its data is
lost, restore it as in the [restore
drill](https://github.com/taradix/.github/blob/main/docs/runbooks/restore-drill.md),
but into the project.

## ProbeFailed

tarapulse's blackbox probe of `instance` has failed for 5m: users can't
reach it. `blackbox-http` probes a URL, `blackbox-smtp` a mail server's
STARTTLS.

First checks: open the URL, or `curl -sv <instance>`, from outside the
network. Then, on the project's host, `docker compose ps` in `/srv/<project>`
and the nginx logs in `/srv/taramux`, which serves every host's web ports.

Fix: start or roll back the project. If only bender fails while it works from
outside, look at bender's DNS and network instead.

## CertExpiring

A certificate on `instance` expires in under 14 days, so taracert's renewal
has failed for about two weeks.

First checks, on the project's host:

```sh
cd /srv/<project> && docker compose logs --since 7d certbot
```

Fix: renewals go through taramux's ACME forward, so a failed challenge is
often taramux or DNS. Once fixed, `docker compose restart certbot` retries at
once.

## NodeFilesystemLowSpace

A filesystem on `host` has had less than 10% free for 15m.

First checks, on the host:

```sh
df -h <mountpoint>
docker system df
sudo du -xh --max-depth=1 /var/lib/docker/volumes | sort -h | tail
```

Fix: remove unused images with `docker image prune -a`. Never prune volumes,
which hold the projects' data. If tararchive's repositories grew, compact
them as in tararchive's README, "Pruning".

## NodeMemoryLow

`host` has had less than 10% of its memory available for 15m.

First checks, on the host: `free -h` and `docker stats --no-stream`.

Fix: restart the service that grew, and open an issue in its project if it
keeps growing.

## ScrapeDurationHigh

A scrape took more than 5s for 10m, close to the point where it times out
and the target reads as down.

First checks: in Grafana's Explore, `max_over_time(scrape_duration_seconds[5m]) > 5`
gives the `job`, `instance` and `host`.

Fix: often cAdvisor on a busy host. Lower the exporter's load or raise the
job's `scrape_interval` and `scrape_timeout` in its Prometheus.

## ProjectAlert

A project's own alert, evaluated in its Prometheus and re-fired here, as in
[ADR 3](https://github.com/taradix/.github/blob/main/docs/adr/0003-projects-own-their-alerts.md).
`project_alert` is its name, and its `summary` and `description` labels say
what's wrong. Its project owns its runbook.

To silence it, match `project_alert=<name>` instead of `alertname`.

## SecurityAlertOpen

GitHub has an open high or critical code scanning or Dependabot alert, or a
secret scanning alert, in `repository`. The description links to it.

Fix:

- Dependabot: merge the Renovate or Dependabot update, or upgrade by hand.
- Code scanning: fix the code, or dismiss the alert on GitHub with the
  reason if it's a false positive.
- Secret scanning: rotate the secret first, as in the [rotate secrets
  runbook](https://github.com/taradix/.github/blob/main/docs/runbooks/rotate-secrets.md),
  then close the alert as revoked.

It resolves on the exporter's next poll after the alert closes.

## SecurityScanFailed

The last completed `security-scan` run of `repository` failed, timed out or
didn't start. Its findings don't fail it: they come as SecurityAlertOpen. So
the scan itself broke, like an image it couldn't pull or a broken workflow.

First checks:

```sh
gh run list --repo <repository> --workflow security-scan --limit 3
gh run view <run id> --repo <repository> --log-failed
```

Fix: fix the workflow or the project's image list, or re-run a run that
broke on an outage, with `gh run rerun <run id> --repo <repository>`.

## SecurityScanStale

`repository` has had no successful security scan in 8 days: its scan is
missing, never succeeded, or stopped running.

First checks: `gh workflow list --repo <repository> --all`. GitHub disables a
public repository's scheduled workflows after 60 days without activity.

Fix: `gh workflow enable security-scan --repo <repository>`, or add the
workflow as in the [new repo
runbook](https://github.com/taradix/.github/blob/main/docs/runbooks/new-repo.md).
A repository that won't run it belongs in `GITHUB_SECURITY_EXCLUDED`.

## GitHubSourceDown

The GitHub exporter has failed to collect `source` for 1h. Its alerts hold
their last state meanwhile, so they neither fire nor resolve.

First checks, on bender:

```sh
cd /srv/tarapulse && docker compose logs --since 1h github-exporter
docker compose run --rm github-exporter python -m tarapulse.github --check
```

Fix: usually the GitHub App lost a permission or its installation on a
repository, or GitHub is down. See the README, "GitHub exporter".
