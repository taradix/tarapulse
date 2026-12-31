"""Integration tests for the alloy and docker-proxy services."""

from hamcrest import assert_that, has_item, has_properties
from httpx import HTTPError, get, post
from pytest_xdocker.retry import retry


def assert_loki_has_logs_of(loki_service, project, service):
    response = get(
        f"http://{loki_service.ip}:3100/loki/api/v1/query_range",
        params={"query": f'{{compose_project="{project}"}}', "limit": 100},
    )
    response.raise_for_status()
    services = [stream["stream"]["compose_service"] for stream in response.json()["data"]["result"]]
    assert_that(services, has_item(service))


def test_alloy_ships_container_logs_to_loki(alloy_service, loki_service, compose_project_name):
    retry(assert_loki_has_logs_of, loki_service, compose_project_name, "docker-proxy").catching(
        (HTTPError, AssertionError), tries=60
    )


def test_docker_proxy_refuses_writes(docker_proxy_service):
    response = post(f"http://{docker_proxy_service.ip}:2375/containers/create", json={"Image": "alpine"})

    assert_that(response, has_properties(status_code=403))
