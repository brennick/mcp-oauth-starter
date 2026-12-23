"""An MCP server that rolls dice, behind password-approved OAuth.

Settings come from environment variables:

    PUBLIC_URL          URL that clients use, without /mcp. Required.
    APPROVAL_PASSWORD   At least 16 characters. Required.
    STATE_FILE          Default data/oauth.json.
    ALLOW_REGISTRATION  Set to false to accept only clients with a metadata document.
    HOST, PORT          Address to listen on. Default 127.0.0.1 and 8000.
    TRUSTED_PROXIES     Addresses or networks whose X-Forwarded-* headers to believe. Default none.
"""

import os
import random
from urllib.parse import urlsplit

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response

from mcp_oauth_starter import SingleUserOAuthProvider


def create_server() -> FastMCP:
    auth = SingleUserOAuthProvider(
        base_url=os.environ["PUBLIC_URL"],
        password=os.environ["APPROVAL_PASSWORD"],
        state_file=os.environ.get("STATE_FILE", "data/oauth.json"),
        allow_registration=os.environ.get("ALLOW_REGISTRATION", "true").lower() != "false",
    )
    mcp = FastMCP("Dice", auth=auth)

    @mcp.tool
    def roll_dice(count: int = 1, sides: int = 6) -> list[int]:
        """Roll `count` dice with `sides` sides each."""
        if not (1 <= count <= 100 and 2 <= sides <= 1000):
            raise ValueError("count must be 1 to 100, and sides 2 to 1000")
        return [random.randint(1, sides) for _ in range(count)]

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> Response:
        return PlainTextResponse("ok")

    return mcp


def main() -> None:
    public_url = urlsplit(os.environ["PUBLIC_URL"])
    trusted_proxies = os.environ.get("TRUSTED_PROXIES", "")
    create_server().run(
        transport="http",
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8000")),
        # By default FastMCP checks these two only when it listens on localhost, if at all.
        host_origin_protection=True,
        allowed_hosts=[public_url.hostname or ""],
        allowed_origins=[f"{public_url.scheme}://{public_url.netloc}"],
        # Uvicorn trusts X-Forwarded-For from localhost unless it is told otherwise.
        uvicorn_config={
            "proxy_headers": bool(trusted_proxies),
            "forwarded_allow_ips": trusted_proxies,
        },
    )


if __name__ == "__main__":
    main()
