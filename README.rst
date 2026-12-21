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

Setup
-----

Copy ``.env.example`` to ``.env`` and fill in the values:

.. code-block:: text

    cp .env.example .env

Issue the first certificate, as described in `taracert
<https://github.com/taradix/taracert#first-certificate>`_.

Deploy:

.. code-block:: text

    make deploy


Contributing
------------

See `how to contribute <https://github.com/taradix/.github/blob/main/docs/CONTRIBUTING.md>`_.
