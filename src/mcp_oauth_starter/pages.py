"""The pages the server's owner sees in the browser."""

from html import escape

from pydantic import AnyUrl
from starlette.responses import HTMLResponse

from mcp_oauth_starter.clients import Client, is_loopback

_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{ color-scheme: light dark; font: 16px/1.5 system-ui, sans-serif; }}
body {{ margin: 0; padding: 10vh 1rem; background: light-dark(#f2f5f3, #111412); }}
main {{
  max-width: 24rem; margin: auto; padding: .5rem 1.75rem 1rem; border-radius: 12px;
  background: light-dark(#fff, #1c211e); border: 1px solid light-dark(#d5ddd8, #333b36);
}}
h1 {{ font-size: 1.25rem; }}
strong {{ overflow-wrap: anywhere; }}
label, input, button {{ display: block; width: 100%; box-sizing: border-box; font: inherit; }}
input, button {{ margin: .25rem 0 1rem; padding: .6rem; border-radius: 8px; }}
input {{ border: 1px solid light-dark(#8a958f, #6c7771); background: transparent; }}
button {{ border: 0; background: #15803d; color: #fff; font-weight: 600; cursor: pointer; }}
.error {{ color: light-dark(#b00020, #ff8a80); }}
</style>
</head>
<body>
<main>
<h1>{title}</h1>
{body}
</main>
</body>
</html>
"""

_HEADERS = {
    "Cache-Control": "no-store",
    # No form-action here: browsers also apply it to the redirect that follows the form, which
    # would block the return to the client.
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    # Not no-referrer: that makes browsers send "Origin: null" with the form, and an Origin check
    # in front of this page would then refuse it.
    "Referrer-Policy": "same-origin",
}


def message_page(title: str, text: str, status_code: int) -> HTMLResponse:
    body = f"<p>{escape(text)}</p>"
    return HTMLResponse(_PAGE.format(title=escape(title), body=body), status_code, _HEADERS)


def approval_page(
    server: str,
    client: Client,
    redirect_uri: AnyUrl,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    source = ""
    if client.document_host:
        source = f" Its details come from <strong>{escape(client.document_host)}</strong>."
    host = f"<strong>{escape(redirect_uri.host or '')}</strong>"
    if is_loopback(redirect_uri):
        access = f"""If you approve, access goes to an app on this computer ({host}). Any app on it
could be asking, whatever name is shown here."""
    else:
        access = f"""If you approve, access goes to {host}. Apps choose their own names, so check
that address."""
    problem = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    # The form has no action, so it posts back to this same URL, whatever path a proxy serves it on.
    body = f"""<p>An app calling itself <strong>{escape(client.client_name or "unnamed")}</strong>
wants to connect to <strong>{escape(server)}</strong>.{source}</p>
<p>{access}</p>
<p>Approve only if you started this just now.</p>
{problem}
<form method="post">
<label for="password">Approval password</label>
<input id="password" name="password" type="password" autocomplete="current-password"
 required autofocus>
<button>Approve</button>
</form>"""
    page = _PAGE.format(title="Approve access", body=body)
    return HTMLResponse(page, status_code, _HEADERS)
