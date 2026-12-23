"""A FastMCP server with the provider attached, and the requests a client and a browser send it."""

import base64
import hashlib
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
from fastmcp import FastMCP
from starlette.responses import PlainTextResponse
from starlette.testclient import TestClient
from starlette.types import ASGIApp, Receive, Scope, Send

from mcp_oauth_starter import SingleUserOAuthProvider

PUBLIC_URL = "https://mcp.example.com"
CALLBACK = "https://client.example/callback"
PASSWORD = "correct horse battery"
VERIFIER = "v" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
)


def query(response: httpx2.Response) -> dict[str, str]:
    """The query parameters of the URL a response redirects to."""
    return {
        key: values[0]
        for key, values in parse_qs(urlsplit(response.headers["location"]).query).items()
    }


def strip_prefix(app: ASGIApp, prefix: str) -> ASGIApp:
    """A gateway that serves an app under a path. Discovery URLs keep their path: see RFC 8414."""

    async def gateway(scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if path.startswith(f"{prefix}/"):
            scope = {**scope, "path": path.removeprefix(prefix)}
        elif scope["type"] == "http" and not path.startswith("/.well-known/"):
            return await PlainTextResponse("no such app", 404)(scope, receive, send)
        await app(scope, receive, send)

    return gateway


class App:
    def __init__(self, state_file: Path, path: str = "", **settings: Any) -> None:
        self.path = path
        self.url = PUBLIC_URL + path
        settings = {"base_url": self.url, "password": PASSWORD, **settings}
        self.provider = SingleUserOAuthProvider(state_file=state_file, **settings)
        self.state_file = state_file
        self.mcp = FastMCP("Test", auth=self.provider)
        self.http = self._start()

    def _start(self) -> TestClient:
        asgi_app: ASGIApp = self.mcp.http_app(stateless_http=True, json_response=True)
        if self.path:
            asgi_app = strip_prefix(asgi_app, self.path)
        return TestClient(asgi_app, base_url=self.url, follow_redirects=False)

    def rebuild(self) -> None:
        self.http.__exit__(None, None, None)
        self.http = self._start()
        self.http.__enter__()

    def register(self, **metadata: Any) -> httpx2.Response:
        body = {"client_name": "Test client", "redirect_uris": [CALLBACK], **metadata}
        return self.http.post("/register", json=body)

    def client_id(self) -> str:
        return str(self.register().json()["client_id"])

    def authorize(self, client_id: str, **changes: str | None) -> httpx2.Response:
        """Start a sign-in. Pass a parameter to change it, or None to leave it out."""
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": CALLBACK,
            "state": "client-state",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "resource": f"{self.url}/mcp",
            **changes,
        }
        return self.http.get(
            "/authorize", params={key: value for key, value in params.items() if value is not None}
        )

    def approval_url(self, client_id: str, **changes: str | None) -> str:
        return str(self.authorize(client_id, **changes).headers["location"])

    def approve(
        self, url: str, password: str = PASSWORD, headers: dict[str, str] | None = None
    ) -> httpx2.Response:
        return self.http.post(url, data={"password": password}, headers=headers)

    def exchange(self, client_id: str, code: str, **changes: str) -> httpx2.Response:
        data = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "code_verifier": VERIFIER,
            "redirect_uri": CALLBACK,
            **changes,
        }
        return self.http.post("/token", data=data)

    def refresh(self, client_id: str, refresh_token: str) -> httpx2.Response:
        data = {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        }
        return self.http.post("/token", data=data)

    def connect(self, client_id: str) -> dict[str, Any]:
        """Go through the whole flow and return the token response."""
        code = query(self.approve(self.approval_url(client_id)))["code"]
        tokens: dict[str, Any] = self.exchange(client_id, code).json()
        return tokens

    def call(self, access_token: str | None) -> httpx2.Response:
        """List the server's tools."""
        headers = {"Accept": "application/json, text/event-stream"}
        if access_token is not None:
            headers["Authorization"] = f"Bearer {access_token}"
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        return self.http.post("/mcp", json=body, headers=headers)
