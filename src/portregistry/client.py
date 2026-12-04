"""HTTP client for the daemon API, shared by the CLI (sync) and the TUI (async).

Clients never import Django, never open SQLite and never run discovery: the
daemon is the single source of truth.
"""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator, Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import httpx

from portregistry.config import Config, load_config, read_token
from portregistry.core.daemon_proof import PROOF_PATH, new_challenge, proof_matches
from portregistry.daemon.lock import read_state, state_process_alive
from portregistry.exceptions import ApiError, DaemonIdentityError, DaemonNotRunningError
from portregistry.paths import AppPaths, get_paths

API_PREFIX = "/api/v1"
USER_AGENT = "portregistry-client"
#: How long a successful daemon proof is trusted before it is checked again.
#: Connection failures also force a new check (the daemon may have restarted).
PROOF_TTL_SECONDS = 10.0
PROOF_TIMEOUT = 5.0
_CONNECTION_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.RemoteProtocolError)


@dataclass(frozen=True)
class ClientSettings:
    base_url: str
    token: str | None


def resolve_settings(paths: AppPaths | None = None, config: Config | None = None) -> ClientSettings:
    paths = paths or get_paths()
    config = config or load_config(paths)
    base_url = config.base_url
    state = read_state(paths.state_file)
    if state_process_alive(state):
        assert state is not None
        host = str(state.get("host") or "127.0.0.1")
        if host in ("0.0.0.0", "::"):
            host = "127.0.0.1"
        if ":" in host:
            host = f"[{host}]"
        base_url = f"http://{host}:{state.get('port')}"
    return ClientSettings(base_url=base_url, token=read_token(paths))


def _not_running(base_url: str) -> DaemonNotRunningError:
    return DaemonNotRunningError(
        f"Cannot reach the PortRegistry daemon at {base_url}. "
        "Start it with: portregistry daemon start"
    )


def _api_error(response: httpx.Response) -> ApiError:
    code, message = "http_error", f"HTTP {response.status_code}"
    details: dict[str, Any] = {}
    try:
        payload = response.json()
        err = payload.get("error", {}) if isinstance(payload, dict) else {}
        code = err.get("code", code)
        message = err.get("message", message)
        details = err.get("details", {}) or {}
    except ValueError:
        pass
    if response.status_code == 401 and code in ("not_authenticated", "authentication_failed"):
        message += " (the local API token is in the PortRegistry config directory; see `portregistry paths`)"
    return ApiError(response.status_code, code, message, details)


def _timeout(timeout: float | None) -> dict[str, Any]:
    return {} if timeout is None else {"timeout": timeout}


def client_ancestor_header(limit: int = 64) -> str:
    """This process and its parents (comma-separated PIDs)."""
    import os

    import psutil

    pids = [os.getpid()]
    try:
        pids.extend(p.pid for p in psutil.Process().parents())
    except psutil.Error:
        pass
    return ",".join(str(p) for p in pids[:limit])


def control_headers(client_name: str) -> dict[str, str]:
    """Headers for process-control requests: who is asking, and this process's own
    parent chain. The daemon only ever uses the chain to *refuse* stopping those
    processes, so the program making the request can never stop itself or its shell."""
    return {
        "X-PortRegistry-Client": client_name,
        "X-PortRegistry-Client-Ancestors": client_ancestor_header(),
    }


def _headers() -> dict[str, str]:
    # The token is deliberately NOT a default header: it is added per request,
    # only after the server has proved it is the daemon (see _ProofState).
    return {"User-Agent": USER_AGENT, "Accept": "application/json"}


def _unverified(base_url: str, reason: str) -> DaemonIdentityError:
    return DaemonIdentityError(
        f"Something is answering at {base_url}, but it could not prove that it is your "
        f"PortRegistry daemon ({reason}), so the API token was not sent. Another program may "
        "be using the daemon's port; check with `portregistry doctor`. If you just upgraded "
        "PortRegistry, restart the daemon: `portregistry daemon stop --force`, then "
        "`portregistry daemon start`.",
        details={"url": base_url, "reason": reason},
    )


def _check_proof(response: httpx.Response, token: str, challenge: str, base_url: str) -> None:
    if response.status_code != 200:
        raise _unverified(base_url, f"HTTP {response.status_code} from the proof endpoint")
    try:
        payload = response.json()
    except ValueError as exc:
        raise _unverified(base_url, "the proof response was not JSON") from exc
    proof = payload.get("proof") if isinstance(payload, dict) else None
    if not proof_matches(token, challenge, proof):
        raise _unverified(base_url, "wrong proof")


class _ProofState:
    """Tracks whether (and how recently) the server proved it knows the token."""

    def __init__(self, token: str | None, enabled: bool) -> None:
        self.token = token
        self.enabled = enabled and bool(token)
        self._verified_at: float | None = None

    @property
    def needed(self) -> bool:
        if not self.enabled:
            return False
        return self._verified_at is None or (
            time.monotonic() - self._verified_at > PROOF_TTL_SECONDS
        )

    def mark_verified(self) -> None:
        self._verified_at = time.monotonic()

    def reset(self) -> None:
        self._verified_at = None

    def auth_header(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}


def verify_daemon(
    base_url: str,
    token: str,
    *,
    timeout: float = PROOF_TIMEOUT,
    transport: httpx.BaseTransport | None = None,
) -> None:
    """Raise unless the server at ``base_url`` proves it knows ``token``.

    Sends no credentials. Raises :class:`DaemonNotRunningError` when nothing
    answers and :class:`DaemonIdentityError` when the answer is wrong.
    """
    with httpx.Client(
        base_url=base_url.rstrip("/"), headers=_headers(), timeout=timeout, transport=transport
    ) as http:
        _prove_sync(http, base_url.rstrip("/"), token)


def _prove_sync(http: httpx.Client, base_url: str, token: str) -> None:
    challenge = new_challenge()
    try:
        response = http.post(PROOF_PATH, json={"challenge": challenge}, timeout=PROOF_TIMEOUT)
    except _CONNECTION_ERRORS as exc:
        raise _not_running(base_url) from exc
    except httpx.TimeoutException as exc:
        raise ApiError(0, "timeout", f"Request to the daemon timed out: {exc}") from exc
    _check_proof(response, token, challenge, base_url)


class ApiClient:
    """Sync API client.

    With ``verify_daemon=True`` (the default for :meth:`from_environment`), the
    token is only sent after the server proves it is the daemon.
    """

    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
        verify_daemon: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._proof = _ProofState(token, verify_daemon)
        self._client = httpx.Client(
            base_url=self.base_url, timeout=timeout, headers=_headers(), transport=transport
        )

    @classmethod
    def from_environment(cls, **kwargs: Any) -> ApiClient:
        settings = resolve_settings()
        kwargs.setdefault("verify_daemon", True)
        return cls(settings.base_url, settings.token, **kwargs)

    def _auth(self) -> dict[str, str]:
        if self._proof.needed:
            assert self._proof.token is not None
            _prove_sync(self._client, self.base_url, self._proof.token)
            self._proof.mark_verified()
        return self._proof.auth_header()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ApiClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        url = path if path.startswith("/") else f"{API_PREFIX}/{path}"
        clean_params = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
        merged = {**self._auth(), **(headers or {})}
        try:
            response = self._client.request(
                method,
                url,
                params=clean_params,
                json=json_body,
                headers=merged,
                **_timeout(timeout),
            )
        except _CONNECTION_ERRORS as exc:
            self._proof.reset()
            raise _not_running(self.base_url) from exc
        except httpx.TimeoutException as exc:
            raise ApiError(0, "timeout", f"Request to the daemon timed out: {exc}") from exc
        if response.status_code >= 400:
            raise _api_error(response)
        if not response.content:
            return None
        return response.json()

    def get(self, path: str, **params: Any) -> Any:
        return self.request("GET", path, params=params)

    def post(
        self,
        path: str,
        body: Any = None,
        *,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        return self.request(
            "POST",
            path,
            json_body=body if body is not None else {},
            headers=headers,
            timeout=timeout,
        )

    def patch(self, path: str, body: Any) -> Any:
        return self.request("PATCH", path, json_body=body)

    def put(self, path: str, body: Any) -> Any:
        return self.request("PUT", path, json_body=body)

    def delete(self, path: str) -> Any:
        return self.request("DELETE", path)

    def list_all(self, path: str, *, max_items: int = 5000, **params: Any) -> list[Any]:
        """Fetch every page of a paginated list endpoint (bounded)."""
        items: list[Any] = []
        offset = 0
        page_size = 500
        while len(items) < max_items:
            page = self.get(path, limit=page_size, offset=offset, **params)
            results = page.get("results", []) if isinstance(page, dict) else page
            items.extend(results)
            if not isinstance(page, dict) or not page.get("next") or not results:
                break
            offset += len(results)
        return items[:max_items]

    def health(self) -> dict[str, Any]:
        return self.get("health/")

    def stream_events(self, read_timeout: float = 60.0) -> Iterator[tuple[str, dict[str, Any]]]:
        """Blocking iterator of ``(event, data)`` from the SSE stream until it closes."""
        url = f"{API_PREFIX}/events/stream/"
        try:
            with self._client.stream(
                "GET", url, headers=self._auth(), timeout=httpx.Timeout(10.0, read=read_timeout)
            ) as response:
                if response.status_code >= 400:
                    response.read()
                    raise _api_error(response)
                yield from parse_sse_lines(response.iter_lines())
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise _not_running(self.base_url) from exc
        finally:
            # The stream ends when the daemon stops: prove it again on reconnect.
            self._proof.reset()


def parse_sse_lines(lines: Iterable[str]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Parse Server-Sent Event lines into ``(event, data)`` pairs."""
    event = "message"
    data_lines: list[str] = []
    for line in lines:
        if line == "":
            if data_lines:
                try:
                    payload = json.loads("\n".join(data_lines))
                except ValueError:
                    payload = {"raw": "\n".join(data_lines)}
                yield event, payload
            event, data_lines = "message", []
        elif line.startswith(":"):
            continue
        elif line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].strip())


class AsyncApiClient:
    """Async API client; same token-proof rules as :class:`ApiClient`."""

    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        timeout: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
        verify_daemon: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._proof = _ProofState(token, verify_daemon)
        self._client = httpx.AsyncClient(
            base_url=self.base_url, timeout=timeout, headers=_headers(), transport=transport
        )

    @classmethod
    def from_environment(cls, **kwargs: Any) -> AsyncApiClient:
        settings = resolve_settings()
        kwargs.setdefault("verify_daemon", True)
        return cls(settings.base_url, settings.token, **kwargs)

    async def _auth(self) -> dict[str, str]:
        if self._proof.needed:
            assert self._proof.token is not None
            challenge = new_challenge()
            try:
                response = await self._client.post(
                    PROOF_PATH, json={"challenge": challenge}, timeout=PROOF_TIMEOUT
                )
            except _CONNECTION_ERRORS as exc:
                raise _not_running(self.base_url) from exc
            except httpx.TimeoutException as exc:
                raise ApiError(0, "timeout", f"Request to the daemon timed out: {exc}") from exc
            _check_proof(response, self._proof.token, challenge, self.base_url)
            self._proof.mark_verified()
        return self._proof.auth_header()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        url = path if path.startswith("/") else f"{API_PREFIX}/{path}"
        clean_params = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
        merged = {**(await self._auth()), **(headers or {})}
        try:
            response = await self._client.request(
                method,
                url,
                params=clean_params,
                json=json_body,
                headers=merged,
                **_timeout(timeout),
            )
        except _CONNECTION_ERRORS as exc:
            self._proof.reset()
            raise _not_running(self.base_url) from exc
        except httpx.TimeoutException as exc:
            raise ApiError(0, "timeout", f"Request to the daemon timed out: {exc}") from exc
        if response.status_code >= 400:
            raise _api_error(response)
        if not response.content:
            return None
        return response.json()

    async def get(self, path: str, **params: Any) -> Any:
        return await self.request("GET", path, params=params)

    async def post(
        self,
        path: str,
        body: Any = None,
        *,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        return await self.request(
            "POST",
            path,
            json_body=body if body is not None else {},
            headers=headers,
            timeout=timeout,
        )

    async def patch(self, path: str, body: Any) -> Any:
        return await self.request("PATCH", path, json_body=body)

    async def delete(self, path: str) -> Any:
        return await self.request("DELETE", path)

    async def results(self, path: str, **params: Any) -> list[Any]:
        page = await self.get(path, **params)
        return page.get("results", []) if isinstance(page, dict) else page

    async def stream_events(self) -> AsyncIterator[tuple[str, dict[str, Any]]]:
        """Yield ``(event, data)`` pairs from the SSE stream until it closes."""
        url = f"{API_PREFIX}/events/stream/"
        try:
            async with self._client.stream(
                "GET", url, headers=await self._auth(), timeout=httpx.Timeout(10.0, read=60.0)
            ) as response:
                if response.status_code >= 400:
                    await response.aread()
                    raise _api_error(response)
                event = "message"
                data_lines: list[str] = []
                async for line in response.aiter_lines():
                    if line == "":
                        if data_lines:
                            try:
                                payload = json.loads("\n".join(data_lines))
                            except ValueError:
                                payload = {"raw": "\n".join(data_lines)}
                            yield event, payload
                        event, data_lines = "message", []  # reset after dispatch
                    elif line.startswith(":"):
                        continue
                    elif line.startswith("event:"):
                        event = line[6:].strip()
                    elif line.startswith("data:"):
                        data_lines.append(line[5:].strip())
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise _not_running(self.base_url) from exc
        finally:
            # The stream ends when the daemon stops: prove it again on reconnect.
            self._proof.reset()
