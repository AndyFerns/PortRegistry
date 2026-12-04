"""The daemon proves it knows the token before any client sends it.

Regression tests for token disclosure: with the daemon stopped, any local
program could bind the daemon's port and read the token from the
``Authorization`` header of the next CLI/TUI request.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from django.test import Client

from portregistry import client as client_mod
from portregistry.client import ApiClient, AsyncApiClient, verify_daemon
from portregistry.core.daemon_proof import (
    PROOF_PATH,
    compute_proof,
    new_challenge,
    proof_matches,
    valid_challenge,
)
from portregistry.exceptions import DaemonIdentityError, DaemonNotRunningError
from tests.conftest import TEST_TOKEN

TOKEN = "client-side-token"


# ------------------------------------------------------------------ primitives


def test_proof_round_trip_and_mismatch():
    challenge = new_challenge()
    assert valid_challenge(challenge)
    proof = compute_proof(TOKEN, challenge)
    assert TOKEN not in proof
    assert proof_matches(TOKEN, challenge, proof)
    assert not proof_matches("other-token", challenge, proof)
    assert not proof_matches(TOKEN, new_challenge(), proof)
    assert not proof_matches(TOKEN, challenge, None)


@pytest.mark.parametrize("value", [None, 123, "", "short", "x" * 129, "has space" * 3, "é" * 20])
def test_invalid_challenges(value):
    assert not valid_challenge(value)


# -------------------------------------------------------------------- endpoint


@pytest.mark.django_db
class TestProofEndpoint:
    def post(self, body, **extra):
        return Client().post(
            "/api/v1/auth/proof/", json.dumps(body), content_type="application/json", **extra
        )

    def test_returns_proof_without_authentication(self, app):
        challenge = new_challenge()
        response = self.post({"challenge": challenge})
        assert response.status_code == 200
        data = response.json()
        assert data["service"] == "portregistry"
        assert proof_matches(TEST_TOKEN, challenge, data["proof"])
        assert TEST_TOKEN not in response.content.decode()

    def test_a_bad_authorization_header_does_not_block_it(self, app):
        response = self.post({"challenge": new_challenge()}, HTTP_AUTHORIZATION="Bearer wrong")
        assert response.status_code == 200

    def test_rejects_invalid_challenge(self, app):
        response = self.post({"challenge": "nope"})
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "validation_error"

    def test_follows_token_rotation(self, app):
        app.token = "rotated-token-abcdef"
        challenge = new_challenge()
        data = self.post({"challenge": challenge}).json()
        assert proof_matches("rotated-token-abcdef", challenge, data["proof"])


# ---------------------------------------------------------------- fake servers


class FakeServer:
    """Records every request; ``honest`` servers know TOKEN, impostors do not."""

    def __init__(self, *, honest: bool, proof_status: int = 200) -> None:
        self.honest = honest
        self.proof_status = proof_status
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == PROOF_PATH:
            if self.proof_status != 200:
                return httpx.Response(self.proof_status, json={"error": {"code": "not_found"}})
            challenge = json.loads(request.content)["challenge"]
            secret = TOKEN if self.honest else "guessed-token"
            return httpx.Response(200, json={"proof": compute_proof(secret, challenge)})
        return httpx.Response(200, json={"status": "ok"})

    @property
    def leaked(self) -> bool:
        return any(TOKEN in r.headers.get("Authorization", "") for r in self.requests)

    @property
    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]


def sync_client(server: FakeServer) -> ApiClient:
    return ApiClient(
        "http://daemon", TOKEN, transport=httpx.MockTransport(server.handle), verify_daemon=True
    )


def async_client(server: FakeServer) -> AsyncApiClient:
    async def handle(request: httpx.Request) -> httpx.Response:
        return server.handle(request)

    return AsyncApiClient(
        "http://daemon", TOKEN, transport=httpx.MockTransport(handle), verify_daemon=True
    )


# ----------------------------------------------------------------- sync client


@pytest.mark.parametrize("proof_status", [200, 404, 500])
def test_sync_client_never_sends_token_to_an_impostor(proof_status):
    server = FakeServer(honest=False, proof_status=proof_status)
    with sync_client(server) as api, pytest.raises(DaemonIdentityError) as info:
        api.get("status/")
    assert "token was not sent" in info.value.message
    assert server.paths == [PROOF_PATH]
    assert not server.leaked


def test_sync_client_proves_once_then_sends_token():
    server = FakeServer(honest=True)
    with sync_client(server) as api:
        api.get("status/")
        api.get("ports/")
    assert server.paths == [PROOF_PATH, "/api/v1/status/", "/api/v1/ports/"]
    assert "Authorization" not in server.requests[0].headers
    assert server.requests[1].headers["Authorization"] == f"Bearer {TOKEN}"


def test_sync_client_proves_again_after_ttl(monkeypatch):
    server = FakeServer(honest=True)
    now = [1000.0]
    monkeypatch.setattr(client_mod.time, "monotonic", lambda: now[0])
    with sync_client(server) as api:
        api.get("status/")
        now[0] += client_mod.PROOF_TTL_SECONDS + 1
        api.get("status/")
    assert server.paths.count(PROOF_PATH) == 2


def test_sync_client_proves_again_after_a_connection_error():
    server = FakeServer(honest=True)
    fail = [False]

    def handle(request: httpx.Request) -> httpx.Response:
        if fail[0]:
            fail[0] = False
            raise httpx.ConnectError("refused", request=request)
        return server.handle(request)

    with ApiClient(
        "http://daemon", TOKEN, transport=httpx.MockTransport(handle), verify_daemon=True
    ) as api:
        api.get("status/")
        fail[0] = True
        with pytest.raises(DaemonNotRunningError):
            api.get("status/")
        server.honest = False  # an impostor took the port while the daemon was down
        with pytest.raises(DaemonIdentityError):
            api.get("status/")
    assert server.paths == [PROOF_PATH, "/api/v1/status/", PROOF_PATH]
    assert sum(TOKEN in r.headers.get("Authorization", "") for r in server.requests) == 1


def test_sync_stream_never_sends_token_to_an_impostor():
    server = FakeServer(honest=False)
    with sync_client(server) as api, pytest.raises(DaemonIdentityError):
        list(api.stream_events())
    assert not server.leaked


def test_unverified_client_keeps_old_behaviour():
    """Direct construction (tests, explicit callers) does not add a round trip."""
    server = FakeServer(honest=True)
    with ApiClient("http://daemon", TOKEN, transport=httpx.MockTransport(server.handle)) as api:
        api.get("status/")
    assert server.paths == ["/api/v1/status/"]


def test_from_environment_verifies_by_default(monkeypatch):
    monkeypatch.setattr(
        client_mod,
        "resolve_settings",
        lambda: client_mod.ClientSettings(base_url="http://daemon", token=TOKEN),
    )
    assert ApiClient.from_environment()._proof.enabled
    assert AsyncApiClient.from_environment()._proof.enabled


def test_verify_daemon_helper():
    verify_daemon(
        "http://daemon", TOKEN, transport=httpx.MockTransport(FakeServer(honest=True).handle)
    )
    impostor = FakeServer(honest=False)
    with pytest.raises(DaemonIdentityError):
        verify_daemon("http://daemon", TOKEN, transport=httpx.MockTransport(impostor.handle))
    assert not impostor.leaked


# ---------------------------------------------------------------- async client


def test_async_client_never_sends_token_to_an_impostor():
    server = FakeServer(honest=False)

    async def run() -> None:
        api = async_client(server)
        try:
            with pytest.raises(DaemonIdentityError):
                await api.get("status/")
            with pytest.raises(DaemonIdentityError):
                async for _ in api.stream_events():
                    pass
        finally:
            await api.aclose()

    asyncio.run(run())
    assert not server.leaked
    assert set(server.paths) == {PROOF_PATH}


def test_async_client_proves_then_sends_token():
    server = FakeServer(honest=True)

    async def run() -> None:
        api = async_client(server)
        try:
            await api.get("status/")
            await api.get("ports/")
        finally:
            await api.aclose()

    asyncio.run(run())
    assert server.paths == [PROOF_PATH, "/api/v1/status/", "/api/v1/ports/"]
    assert server.requests[2].headers["Authorization"] == f"Bearer {TOKEN}"


# ----------------------------------------------------------------- daemon stop


@pytest.fixture
def unverified_stop(monkeypatch, tmp_path):
    from portregistry.daemon import control
    from portregistry.paths import AppPaths

    posts: list[str] = []

    def refuse(base_url, token, **kwargs):
        raise DaemonIdentityError("could not prove it is the daemon")

    monkeypatch.setattr(
        control, "daemon_status", lambda p, c: {"running": True, "pid": 4242, "url": "http://d"}
    )
    monkeypatch.setattr(control, "read_state", lambda path: {})
    monkeypatch.setattr(control, "read_token", lambda p: TOKEN)
    monkeypatch.setattr(control, "state_process_alive", lambda state: False)
    monkeypatch.setattr(client_mod, "verify_daemon", refuse)
    monkeypatch.setattr(control.httpx, "post", lambda url, **kw: posts.append(url))
    paths = AppPaths(tmp_path / "config", tmp_path / "data", tmp_path / "logs")
    return control, paths, posts


def test_daemon_stop_refuses_to_send_token_to_unverified_server(unverified_stop):
    from portregistry.exceptions import PortRegistryError

    control, paths, posts = unverified_stop
    with pytest.raises(PortRegistryError) as info:
        control.stop_daemon(paths=paths, timeout=5)
    assert "--force" in info.value.message
    assert posts == []


def test_daemon_stop_force_skips_the_api_when_unverified(unverified_stop):
    control, paths, posts = unverified_stop
    result = control.stop_daemon(paths=paths, timeout=5, force=True)
    assert result["forced"] and not result["graceful"]
    assert posts == []
