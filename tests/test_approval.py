import hmac
import html

import pytest
from conftest import AppFactory
from harness import CALLBACK, PASSWORD, App, query
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response


def test_page_says_who_asks_and_where_access_goes(app: App) -> None:
    name = "<script>alert(1)</script>"
    client_id = app.register(client_name=name).json()["client_id"]

    page = app.http.get(app.approval_url(client_id))

    assert page.status_code == 200
    assert "<strong>client.example</strong>" in page.text
    assert name not in page.text
    assert html.escape(name) in page.text


def test_page_warns_about_apps_on_the_same_computer(app: App) -> None:
    callback = "http://localhost:1234/callback"
    client_id = app.register(redirect_uris=[callback]).json()["client_id"]

    page = app.http.get(app.approval_url(client_id, redirect_uri=callback))

    assert "an app on this computer (<strong>localhost</strong>)" in page.text
    assert "could be asking, whatever name is shown" in page.text


def test_page_cannot_be_framed_or_cached(app: App) -> None:
    headers = app.http.get(app.approval_url(app.client_id())).headers

    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY"
    assert headers["cache-control"] == "no-store"
    # With no-referrer, browsers send "Origin: null" and FastMCP's Origin check refuses the form.
    assert headers["referrer-policy"] == "same-origin"


def test_password_returns_the_browser_to_the_client(app: App) -> None:
    response = app.approve(app.approval_url(app.client_id()))

    # With 307 the browser would send the password on to the client.
    assert response.status_code == 303
    assert response.headers["location"].startswith(f"{CALLBACK}?")
    parameters = query(response)
    assert parameters["state"] == "client-state"
    metadata = app.http.get("/.well-known/oauth-authorization-server").json()
    assert parameters["iss"] == metadata["issuer"]


@pytest.mark.parametrize("wrong", ["", "wrong", PASSWORD + "x", PASSWORD.upper(), "contraseña"])
def test_wrong_password_is_refused(app: App, wrong: str) -> None:
    url = app.approval_url(app.client_id())

    response = app.approve(url, wrong)

    assert response.status_code == 403
    assert "location" not in response.headers
    assert app.approve(url).status_code == 303


def test_missing_or_uploaded_password_is_refused(app: App) -> None:
    url = app.approval_url(app.client_id())

    assert app.http.post(url).status_code == 403
    assert app.http.post(url, files={"password": PASSWORD.encode()}).status_code == 403


def test_non_ascii_password_works(make_app: AppFactory) -> None:
    password = "contraseña muy larga"
    app = make_app(password=password)

    assert app.approve(app.approval_url(app.client_id()), password).status_code == 303


def test_password_is_compared_in_constant_time(app: App, monkeypatch: pytest.MonkeyPatch) -> None:
    """Timing is too noisy to measure here, so check that the comparison is left to hmac."""
    compared: list[bool] = []

    def compare_digest(a: str, b: str) -> bool:
        compared.append(a == b)
        return True

    url = app.approval_url(app.client_id())
    monkeypatch.setattr(hmac, "compare_digest", compare_digest)

    assert app.approve(url, "wrong").status_code == 303
    assert compared == [False]


def test_short_password_is_refused_at_startup(make_app: AppFactory) -> None:
    with pytest.raises(ValueError, match="at least 16 characters"):
        make_app(password="too short")


def test_sign_in_link_works_once(app: App) -> None:
    url = app.approval_url(app.client_id())

    assert app.approve(url).status_code == 303
    assert app.approve(url).status_code == 400
    assert app.http.get(url).status_code == 400


def test_password_attempts_are_limited(app: App) -> None:
    url = app.approval_url(app.client_id())

    assert [app.approve(url, "wrong").status_code for _ in range(5)] == [403] * 5
    assert app.approve(url).status_code == 429


@pytest.mark.parametrize("header", ["X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP"])
def test_forwarded_headers_do_not_reset_the_limit(app: App, header: str) -> None:
    url = app.approval_url(app.client_id())

    for attempt in range(5):
        app.approve(url, "wrong", headers={header: f"192.0.2.{attempt}"})

    assert app.approve(url, "wrong", headers={header: "192.0.2.99"}).status_code == 429


class TestAfterApproval:
    """A server that inserts its own page, for example to link an account at another service."""

    @pytest.fixture
    def app(self, make_app: AppFactory) -> App:
        app = make_app(after_approval="/link")

        @app.mcp.custom_route("/link", methods=["GET", "POST"])
        async def link(request: Request) -> Response:
            session = request.query_params["session"]
            sign_in = app.provider.approved_sign_in(session)
            if sign_in is None:
                return PlainTextResponse("unknown session", 400)
            if request.method == "GET":
                return PlainTextResponse(f"Link an account for {sign_in.client.client_name}")
            return app.provider.finish_sign_in(session)

        # Custom routes are collected when the ASGI app is built.
        app.rebuild()
        return app

    def test_code_is_issued_only_when_the_page_is_done(self, app: App) -> None:
        client_id = app.client_id()

        approved = app.approve(app.approval_url(client_id))
        assert "code" not in query(approved)
        page = approved.headers["location"]
        assert app.http.get(page).text == "Link an account for Test client"

        finished = app.http.post(page)
        assert app.exchange(client_id, query(finished)["code"]).status_code == 200
        assert app.http.post(page).status_code == 400

    def test_session_is_unknown_to_whoever_started_the_sign_in(self, app: App) -> None:
        """Otherwise they could wait for the owner to approve, then finish in their own browser."""
        started = query(app.authorize(app.client_id()))["request"]
        approved = app.approve(f"/approve?request={started}")

        assert query(approved)["session"] != started
        assert app.http.post(f"/link?session={started}").status_code == 400
