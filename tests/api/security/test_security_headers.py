"""The HTTP gateway sends the framing, sniffing and referrer headers on every response.

Contract tests for the other remote-control controls (redirect-safe outbound fetch, webhook
replay, socket tickets) do not apply here: this server has no webhook route, no WebSocket and
fetches no URL a caller names (Graph is the only upstream, at a fixed host), so
tests/api/security/test_security_contract.py.template stays a template.
"""
from __future__ import annotations

from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from onedrive_mcp.server import SecurityHeadersMiddleware


def _client(headers: dict[str, str] | None = None) -> TestClient:
    async def page(_request):
        return PlainTextResponse("ok", headers=headers)

    app = Starlette(routes=[Route("/", page)])
    app.add_middleware(SecurityHeadersMiddleware)
    return TestClient(app)


def test_every_response_carries_the_three_headers() -> None:
    response = _client().get("/")
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_a_header_the_route_already_set_is_kept() -> None:
    response = _client({"Referrer-Policy": "same-origin"}).get("/")
    assert response.headers.get_list("referrer-policy") == ["same-origin"]
