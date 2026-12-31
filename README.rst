TaraPulse
=========

.. image:: https://github.com/taradix/tarapulse/actions/workflows/test.yml/badge.svg
   :target: https://github.com/taradix/tarapulse/actions/workflows/test.yml
   :alt: Test

Monitoring hub with status page, dashboards and alerts. It federates the
`taraprobe <https://github.com/taradix/taraprobe>`_ of each host, as decided in
`ADR 2 <https://github.com/taradix/.github/blob/main/docs/adr/0002-a-probe-per-host.md>`_.
Projects evaluate their own alerts, which it re-fires, as decided in
`ADR 3 <https://github.com/taradix/.github/blob/main/docs/adr/0003-projects-own-their-alerts.md>`_.
Each alert links to its section of `docs/runbooks/alerts.md <docs/runbooks/alerts.md>`_.
Its `GitHub exporter`_ polls the organization's open security alerts and the
runs of each repository's ``security-scan`` workflow. High and critical
alerts, exposed secrets, and failed, missing or stale scans go to the security
chat.

Setup
-----

Copy ``.env.example`` to ``.env`` and fill in the values:

.. code-block:: text

    cp .env.example .env

Issue the first certificate, as described in `taracert
<https://github.com/taradix/taracert#first-certificate>`_.

Set up the `GitHub exporter`_, or leave ``GITHUB_APP_PRIVATE_KEY`` empty
without it.

Deploy:

.. code-block:: text

    make deploy

GitHub exporter
---------------

Setup:

1. Create a Telegram chat for security alerts, add the bot, and set
   ``TELEGRAM_SECURITY_CHAT_ID`` in ``.env``.
2. Create a GitHub App owned by the organization, with no webhook and
   read-only repository permissions on actions, code scanning alerts,
   Dependabot alerts, metadata and secret scanning alerts. Install it on all
   repositories and generate a private key.
3. Set ``GITHUB_ORG``, ``GITHUB_APP_ID`` and ``GITHUB_APP_PRIVATE_KEY`` in
   ``.env``, and ``GITHUB_SECURITY_EXCLUDED`` for the repositories that won't
   run the scan.
4. Check that the app reaches every source and repository, before deploying:

   .. code-block:: text

       docker compose run --rm github-exporter python -m tarapulse.github --check

   It prints each source, up or down with its count of open alerts, and the
   scan status of each expected repository. It exits non-zero when a source
   is down or an expected repository is ``inaccessible``, outside the app's
   installation. It checks against the organization's repositories as the
   app lists them, which may leave out private repositories outside the
   installation, so compare with the organization's own list when it has
   private ones.

Each poll collects four sources on their own: the code scanning, Dependabot
and secret scanning alerts, and the workflow runs. A source that fails keeps
its last results, ``github_security_source_up`` turns 0, and ``GitHubSourceDown``
warns after an hour. Meanwhile, its firing alerts hold, so a failure never
reads as a resolution. They hold through failed scrapes too, and a down
exporter pages as ``TargetDown``. An alert closed on GitHub resolves on the
next poll.

The hold reads each rule's own ``ALERTS`` series, so it survives a
Prometheus restart within the 5-minute lookback. A longer Prometheus outage
resolves the alerts in Alertmanager, as it does every alert, once
Prometheus stops renewing them, and the Watchdog's deadman reports the
outage. They fire again once Prometheus is back and the sources are up.

A scan's status follows its last completed run: ``success``; ``failure`` for
failure, timed_out and startup_failure, which alerts at once; ``incomplete``
for cancelled, skipped, neutral, action_required and stale, which scanned
nothing; ``unknown`` for other conclusions or before its runs load. Otherwise
it's ``never_completed``, ``missing`` without the workflow, or
``inaccessible``. Whatever the status, ``SecurityScanStale`` fires when an
expected repository has had no successful scan in 8 days, after a day's
grace: about 9 days after the last success, so a missed weekly scan plus two
days, or a day after a repository is expected without one.

The security chat gets one message per alert rule and repository, listing its
alerts, repeated weekly while they fire, and another as they resolve. Alerts are identified by their
repository, kind and number, so a new title or severity updates the next
message rather than sending another, while an alert raised to high or
critical fires.

To roll back, revert the change and deploy. The exporter's settings in
``.env`` are then unused.
