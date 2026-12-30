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
Its GitHub exporter polls the organization's open security alerts and the
runs of each repository's ``security-scan`` workflow. High and critical
alerts, exposed secrets, and failed or stale scans go to the security chat.

Setup
-----

Copy ``.env.example`` to ``.env`` and fill in the values:

.. code-block:: text

    cp .env.example .env

Issue the first certificate, as described in `taracert
<https://github.com/taradix/taracert#first-certificate>`_.

For the GitHub exporter, create a GitHub App owned by the organization, with
no webhook and read-only repository permissions on actions, code scanning
alerts, Dependabot alerts, metadata and secret scanning alerts. Install it on
all repositories, generate a private key, and set ``GITHUB_ORG``,
``GITHUB_APP_ID`` and ``GITHUB_APP_PRIVATE_KEY`` in ``.env``.

Deploy:

.. code-block:: text

    make deploy
