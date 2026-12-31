"""Service fixtures."""

import pytest
from httpx import Client


@pytest.fixture(scope="session")
def compose_env(compose_project_name):
    """Environment variables for the services."""
    return {
        "COMPOSE_PROJECT_NAME": compose_project_name,
        "CERT_SELF_SIGNED": "1",
        "CERT_RELOAD_INTERVAL": "1",
        "SERVER_HOSTNAME": "test.local",
        "GRAFANA_ADMIN_PASSWORD": "test",
        "TELEGRAM_BOT_TOKEN": "test",
        "TELEGRAM_PAGE_CHAT_ID": "1",
        "TELEGRAM_SECURITY_CHAT_ID": "3",
        "TELEGRAM_REVIEW_CHAT_ID": "4",
        "TELEGRAM_WARN_CHAT_ID": "2",
        "PROBE_PASSWORD": "test",
    }


@pytest.fixture(scope="session")
def certbot_service(compose_server):
    """Certbot service fixture, with a self-signed dev cert."""
    server = compose_server("Ready")
    with server.run("certbot") as service:
        yield service


@pytest.fixture(scope="session")
def nginx_service(compose_server):
    """Nginx service fixture."""
    server = compose_server("start worker process")
    with server.run("nginx") as service:
        yield service


@pytest.fixture(scope="session")
def alertmanager_service(compose_server):
    """Alertmanager service fixture."""
    server = compose_server("Listening on")
    with server.run("alertmanager") as service:
        yield service


@pytest.fixture(scope="session")
def docker_proxy_service(compose_server):
    """Docker socket proxy service fixture."""
    server = compose_server("Loading success")
    with server.run("docker-proxy") as service:
        yield service


@pytest.fixture(scope="session")
def loki_service(compose_server):
    """Loki service fixture."""
    server = compose_server("Loki started")
    with server.run("loki") as service:
        yield service


@pytest.fixture(scope="session")
def alloy_service(compose_server, docker_proxy_service, loki_service):
    """Alloy service fixture, reading the containers through the docker-proxy service."""
    server = compose_server("now listening for http traffic")
    with server.run("alloy") as service:
        yield service


@pytest.fixture
def nginx_client(nginx_service):
    """Client to the nginx service fixture, over the self-signed dev cert."""
    url = f"https://{nginx_service.ip}"
    with Client(base_url=url, timeout=5.0, verify=False) as client:  # noqa: S501
        yield client
