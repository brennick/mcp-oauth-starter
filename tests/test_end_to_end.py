"""The official MCP client signs in to the example server over real HTTP.

By default this starts `examples/dice_server.py` on a free port. To test a server that is already
running, such as the Docker one, set MCP_TEST_URL and MCP_TEST_PASSWORD.
"""

import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
from harness import PASSWORD
from mcp import Client
from mcp.client.oauth import BrowserAuth

EXAMPLE = Path(__file__).parent.parent / "examples" / "dice_server.py"


@contextmanager
def example_server(tmp_path: Path, **settings: str) -> Iterator[str]:
    """Run the example server and yield its URL."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    environment = {
        "PATH": os.environ["PATH"],
        "PUBLIC_URL": url,
        "PORT": str(port),
        "APPROVAL_PASSWORD": PASSWORD,
        "STATE_FILE": str(tmp_path / "oauth.json"),
        **settings,
    }
    process = subprocess.Popen([sys.executable, str(EXAMPLE)], env=environment)
    try:
        wait_until_healthy(url, process)
        yield url
    finally:
        process.terminate()
        process.wait(timeout=10)


def wait_until_healthy(url: str, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and process.poll() is None:
        try:
            if httpx2.get(f"{url}/health").status_code == 200:
                return
        except httpx2.TransportError:
            time.sleep(0.1)
    raise RuntimeError("the example server did not start")


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[str, str]]:
    """The URL and approval password of a running server."""
    if url := os.environ.get("MCP_TEST_URL"):
        yield url, os.environ["MCP_TEST_PASSWORD"]
    else:
        with example_server(tmp_path) as url:
            yield url, PASSWORD


async def test_official_client_signs_in_calls_a_tool_and_refreshes(
    server: tuple[str, str],
) -> None:
    url, password = server
    visited: list[httpx2.URL] = []

    async def approve_in_browser(start_url: str) -> None:
        async with httpx2.AsyncClient(follow_redirects=True) as browser:
            page = await browser.get(start_url)
            assert "End-to-end test" in page.text
            visited.append(page.url)
            headers = {"Origin": str(page.url.copy_with(raw_path=b"/")).rstrip("/")}
            done = await browser.post(page.url, data={"password": password}, headers=headers)
            assert done.status_code == 200, done.text

    auth = BrowserAuth("End-to-end test", open_url=approve_in_browser)
    async with Client(f"{url}/mcp", auth=auth) as client:
        result = await client.call_tool("roll_dice", {"count": 3, "sides": 6})
        assert not result.is_error
        assert result.structured_content is not None
        rolls = result.structured_content["result"]
        assert len(rolls) == 3
        assert all(1 <= roll <= 6 for roll in rolls)

        session = auth.for_server(f"{url}/mcp")
        old = await session.get_tokens()
        new = await session.refresh()
        assert old is not None
        assert new.access_token != old.access_token
        assert not (await client.call_tool("roll_dice")).is_error

    assert [visit.path for visit in visited] == ["/approve"], "the owner should be asked once"


def attempt_until_limited(url: str, header: str) -> list[int]:
    """Try seven wrong passwords, each claiming to come from a different address."""
    with httpx2.Client(base_url=url) as http:
        client = {
            "redirect_uris": ["http://127.0.0.1/callback"],
            "token_endpoint_auth_method": "none",
        }
        client_id = http.post("/register", json=client).json()["client_id"]
        request = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1/callback",
            "code_challenge": "x" * 43,
            "code_challenge_method": "S256",
        }
        page = http.get("/authorize", params=request).headers["location"]
        return [
            http.post(
                page, data={"password": "wrong"}, headers={header: f"192.0.2.{attempt}"}
            ).status_code
            for attempt in range(7)
        ]


@pytest.mark.parametrize("header", ["X-Forwarded-For", "CF-Connecting-IP"])
def test_example_server_ignores_forwarded_headers(tmp_path: Path, header: str) -> None:
    with example_server(tmp_path) as url:
        assert attempt_until_limited(url, header) == [403] * 5 + [429] * 2


def test_example_server_believes_a_proxy_it_was_told_to_trust(tmp_path: Path) -> None:
    with example_server(tmp_path, TRUSTED_PROXIES="127.0.0.1") as url:
        assert attempt_until_limited(url, "X-Forwarded-For") == [403] * 7


def test_example_server_accepts_only_its_public_host_and_origin(tmp_path: Path) -> None:
    public = {"Host": "mcp.example.com", "Origin": "https://mcp.example.com"}
    with example_server(tmp_path, PUBLIC_URL="https://mcp.example.com") as url:

        def status(**changes: str) -> int:
            return httpx2.post(f"{url}/approve", headers={**public, **changes}).status_code

        assert status() == 400, "the request got through, and has no sign-in to approve"
        assert status(Origin="https://evil.example") == 403
        assert status(Host="evil.example") == 421


def test_example_server_can_turn_registration_off(tmp_path: Path) -> None:
    with example_server(tmp_path, ALLOW_REGISTRATION="false") as url:
        assert httpx2.post(f"{url}/register", json={}).status_code == 404
