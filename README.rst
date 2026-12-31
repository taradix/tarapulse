TaraPulse
=========

.. image:: https://github.com/taradix/tarapulse/actions/workflows/test.yml/badge.svg
   :target: https://github.com/taradix/tarapulse/actions/workflows/test.yml
   :alt: Test

Monitoring hub with status page, dashboards and alerts. It federates the
`taraprobe <https://github.com/taradix/taraprobe>`_ of each host, as decided in
`docs/adr/0001-a-probe-per-host.rst <docs/adr/0001-a-probe-per-host.rst>`_.
Projects evaluate their own alerts, which it re-fires, as decided in
`docs/adr/0002-projects-own-their-alerts.rst <docs/adr/0002-projects-own-their-alerts.rst>`_.
Its `GitHub exporter`_ polls the organization's open security alerts and the
code scanning uploads of each repository's security scan. High and critical
alerts, exposed secrets, and missing or stale scans go to the security chat.
It also polls the open pull requests and the workflow runs: pull requests
open for over a day, and workflows whose last run on the default branch
failed, go to the review chat.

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

1. Create Telegram chats for security alerts and pull requests to review,
   add the bot, and set ``TELEGRAM_SECURITY_CHAT_ID`` and
   ``TELEGRAM_REVIEW_CHAT_ID`` in ``.env``.
2. Create a GitHub App owned by the organization, with no webhook and
   read-only repository permissions on actions, code scanning alerts,
   Dependabot alerts, metadata, pull requests and secret scanning alerts. Install it on all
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

Each poll collects six sources on their own: the code scanning, Dependabot
and secret scanning alerts, the code scanning analyses, and the pull requests
and workflow runs of the installed, unarchived repositories. A source that fails keeps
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

A scan follows the code scanning analyses uploaded on the default branch in
the last 30 days, except CodeQL's: ``uploaded`` with some, ``missing``
without, ``inaccessible``, or ``unknown`` before they load. Its last success
is the oldest of each category's last upload, like zizmor's or an image's
Trivy scan, so a single image whose scan fails holds it back. Whatever the
status, ``SecurityScanStale`` fires when an expected repository's last
success is over 8 days old, after a day's grace: about 9 days after it, so a
missed weekly scan plus two days, or a day after a repository is expected
without one. A category without an upload in 30 days, like a removed image's,
no longer counts.

The security chat gets one message per alert rule and repository, listing its
alerts, repeated weekly while they fire, and another as they resolve. Alerts are identified by their
repository, kind and number, so a new title or severity updates the next
message rather than sending another, while an alert raised to high or
critical fires.

The review chat gets one message listing every pull request open for over a
day, whether its checks failed or it waits for a review, like a major
upgrade Renovate won't automerge. It repeats every 12 hours while any stays
open, and another message follows as they're merged or closed.

It gets another message listing every workflow whose last run on the default
branch failed for over an hour, like ``scan-images`` gating ``promote``,
since nothing deploys until it's fixed. Pull requests' runs are left out, and
a cancelled or skipped run leaves the workflow at its previous run. It
repeats every 12 hours, and another message follows as they pass again.

To roll back, revert the change and deploy. The exporter's settings in
``.env`` are then unused.
