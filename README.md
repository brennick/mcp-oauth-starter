<div align="center">
  <img src="docs/logo.svg" width="96" alt="Logo: a green door with a keyhole">
  <h1>mcp-oauth-starter</h1>
  <p>OAuth sign-in for a self-hosted MCP server that only you use.</p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/approval-dark.png">
    <img src="docs/approval-light.png" width="420" alt="The approval page. It names the app that wants to connect, warns that access goes to an app on this computer, and asks for the approval password.">
  </picture>
</div>

An app like Claude asks to connect to your server. Your browser opens a page that says who is asking, you type your password, and the app gets tokens that expire and can be revoked. It is a small auth provider for [FastMCP](https://gofastmcp.com), with an example server that rolls dice.

It started as the login code shared by two of my own MCP servers.

## Do you need this?

Maybe not. Check these first.

- **A fixed header is simpler.** If your client can send one, give it a long random bearer token and skip OAuth. Claude's Add custom connector dialog [can do this](https://claude.com/docs/connectors/custom/add-unlisted#authenticate-with-request-headers).
- **An identity provider is safer.** If you are fine signing in with Google, GitHub or similar, or if you have more than one user, use one of [FastMCP's integrations](https://gofastmcp.com/servers/auth/authentication). FastMCP's docs recommend that over running your own OAuth server, and so do I.

This is for what is left. You are the only user, you don't want an outside identity provider, and you want OAuth because your client needs it, because you want each app to have its own tokens that expire, or because you want to show a page of your own during sign-in.

FastMCP and the MCP SDK already implement the OAuth endpoints, including PKCE and redirect matching. They leave approval and storage to a provider class that you write. The only standalone one FastMCP ships keeps everything in memory, approves everyone and is meant for tests. This repo is a version of that class you can deploy.

## Quickstart

You need Python 3.11 or newer. Clone this repo, then from its folder:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install .

export PUBLIC_URL=http://127.0.0.1:8000
export APPROVAL_PASSWORD=$(python -c "import secrets; print(secrets.token_urlsafe(24))")
echo $APPROVAL_PASSWORD
python examples/dice_server.py
```

In a second terminal, from the same folder:

```sh
.venv/bin/fastmcp call http://127.0.0.1:8000/mcp roll_dice count=3 --auth oauth
```

This opens a page called "Approve access" in your browser. Type the password that the first terminal printed and press Approve. The second terminal then prints three dice rolls:

<img src="docs/quickstart.png" width="720" alt="Terminal output of the command above: the authorization URL, a note that the client is listening for the callback, and a JSON result with the rolls 6, 3 and 4.">

## Use it in your own server

This is not on PyPI. Install it from a clone, or copy `src/mcp_oauth_starter` into your project.

```python
from mcp_oauth_starter import SingleUserOAuthProvider

auth = SingleUserOAuthProvider(
    base_url="https://mcp.example.com",
    password=os.environ["APPROVAL_PASSWORD"],
    state_file="data/oauth.json",
)
mcp = FastMCP("My server", auth=auth)
```

[examples/dice_server.py](examples/dice_server.py) also shows the host, origin and proxy settings you need when you deploy.

If a gateway serves your server under a path, include the path in `base_url`. The gateway should strip it from every request except the ones that start with `/.well-known/`.

### Add your own step to sign-in

Set `after_approval` if you need the browser for something else before the app gets access, like linking an account at another service. Once the password is accepted the browser goes to your page, and the app gets its code when you call `finish_sign_in`.

```python
auth = SingleUserOAuthProvider(..., after_approval="/link")


@mcp.custom_route("/link", methods=["GET", "POST"])
async def link(request: Request) -> Response:
    session = request.query_params.get("session", "")
    if auth.approved_sign_in(session) is None:
        return PlainTextResponse("This sign-in has expired", 400)
    if request.method == "GET":
        return HTMLResponse('<form method="post"><button>Link account</button></form>')
    return auth.finish_sign_in(session)
```

## Deploy the example

You need a machine with Docker, ports 80 and 443 open, and a hostname that points to it. Copy `.env.example` to `.env`, fill in `DOMAIN` and `APPROVAL_PASSWORD`, then run:

```sh
docker compose up --build --detach
```

Caddy gets the certificate. Your MCP server is at `https://<DOMAIN>/mcp`.

## How sign-in works

1. The app calls `/mcp` without a token. The 401 response tells it where to find the server's OAuth metadata.
2. The app identifies itself with the URL of a [Client ID Metadata Document](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration), or registers itself at `/register`.
3. The app opens `/authorize` in your browser. The request is checked and the browser goes to `/approve`.
4. You check who is asking and type the password. The browser returns to the app with a code that works once, within a minute.
5. The app trades the code for an access token that lasts an hour and a refresh token that lasts 30 days.
6. Each refresh replaces both tokens and starts the 30 days again. Asking again with the old refresh token within a minute returns the same new tokens.

## Security choices

- **Password.** It has to be at least 16 characters and is compared in constant time. Each address gets five attempts a minute. That slows guessing down but the real protection is a random password.
- **Approval page.** It shows the address that access goes to, since apps can pick any name, and warns you when that is just an app on your own computer. Nothing is remembered between approvals, so another site can't approve for you, and the page can't be put in a frame.
- **Stolen codes and tokens.** If a used code or an old refresh token is presented again, that connection is revoked. The refresh token that was just replaced is an exception for one minute, because apps refresh twice at once or lose the response and try again. Someone who stole that token could use it unnoticed in that minute.
- **Storage.** Only hashes of tokens are saved. The file is readable only by the user the server runs as.
- **Request headers.** URLs in the metadata come from `base_url`, never from the request. The example ignores `X-Forwarded-For` unless you list your proxy in `TRUSTED_PROXIES`. Without that, everyone behind the proxy shares one attempt limit. Copy its Uvicorn settings into your own server, because Uvicorn trusts that header from localhost by default.
- **Redirects.** They must use HTTPS or point to your own computer.
- **Other servers.** A sign-in that asks for a different `resource` is refused, and a token only works on the server that issued it.

## Known limits

- It runs as one process. Two workers would overwrite each other's state file.
- Anyone can start a sign-in, and anyone can register an app while `/register` is on. Only the newest of each are kept, so a flood could interrupt a sign-in that is in progress. If your clients use metadata documents, as Claude does, turn registration off with `allow_registration=False`.
- The new tokens are kept in memory for that minute, never on disk. If the server restarts between two tries of the same refresh, the second looks like a stolen token and you have to approve the app again.
- Apps that redirect to a custom scheme like `myapp://` are refused, because the MCP spec only allows HTTPS and localhost.
- The example refuses requests from other websites, so an MCP client that runs inside a web page can't connect to it.
- Changing the password does not disconnect anyone. To disconnect everything, stop the server and delete the state file.
- Only FastMCP 4.2 is supported. The parts of FastMCP this builds on can change in a minor release.

## Development

```sh
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check . && mypy
```

MIT license.
