"""Testing helpers for GitHub."""

from collections.abc import Callable
from functools import cache

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tarapulse.github import GITHUB_API_URL, GitHubApp


@cache
def private_key() -> rsa.RSAPrivateKey:
    """RSA key of the app, generated once since it's slow."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def private_key_pem() -> str:
    return private_key().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ).decode()


class FakeGitHub:
    """GitHub answering from `routes`, a response or a handler per "METHOD path", and the app's token requests.

    Records the requests it gets, and answers 404 to the others.
    """

    def __init__(self, routes: dict[str, httpx.Response | Callable[[httpx.Request], httpx.Response]]) -> None:
        self.routes = {
            "GET /orgs/org/installation": httpx.Response(200, json={"id": 1}),
            "POST /app/installations/1/access_tokens": httpx.Response(
                201, json={"token": "token", "expires_at": "2999-01-01T00:00:00Z"},
            ),
            **routes,
        }
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        route = self.routes.get(f"{request.method} {request.url.path}", httpx.Response(404))
        if callable(route):
            return route(request)
        # A copy, since a response can't be sent twice.
        return httpx.Response(route.status_code, headers=route.headers, content=route.content)

    def app(self) -> GitHubApp:
        client = httpx.Client(base_url=GITHUB_API_URL, transport=httpx.MockTransport(self))
        return GitHubApp("app", private_key_pem(), "org", client)
