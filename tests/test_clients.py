import json
from pathlib import Path

import pytest
from conftest import AppFactory
from fastmcp.server.auth.cimd import CIMDDocument, CIMDFetcher, CIMDFetchError
from harness import CALLBACK, App, query

from mcp_oauth_starter import provider

DOCUMENT_URL = "https://client.example/oauth/metadata.json"


def stored_clients(app: App) -> list[str]:
    return list(json.loads(app.state_file.read_text())["clients"])


def test_registered_client_is_public(app: App) -> None:
    response = app.register(token_endpoint_auth_method="client_secret_post")

    assert response.status_code == 201
    assert response.json()["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in response.json()
    assert stored_clients(app) == [response.json()["client_id"]]


@pytest.mark.parametrize(
    "redirect_uris",
    [
        None,
        [],
        ["http://client.example/callback"],
        ["https://client.example/callback#fragment"],
        ["https://claude.ai@client.example/callback"],
        ["javascript:alert(1)"],
        ["https://client.example/callback", "myapp://callback"],
    ],
)
def test_registration_requires_safe_redirect_uris(
    app: App, redirect_uris: list[str] | None
) -> None:
    assert app.register(redirect_uris=redirect_uris).status_code == 400
    assert not app.state_file.exists()


def test_registration_can_be_turned_off(make_app: AppFactory) -> None:
    app = make_app(allow_registration=False)

    assert app.register().status_code == 404
    metadata = app.http.get("/.well-known/oauth-authorization-server").json()
    assert "registration_endpoint" not in metadata


def test_unused_registrations_cannot_fill_the_disk(
    app: App, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(provider, "MAX_UNUSED_CLIENTS", 3)
    approved = app.client_id()
    app.connect(approved)

    registered = [app.client_id() for _ in range(5)]

    assert stored_clients(app) == [approved, *registered[-3:]]
    assert app.register(client_name="x" * 5000).status_code == 400


def test_unregistered_redirect_uri_is_refused_without_redirecting(app: App) -> None:
    response = app.authorize(app.client_id(), redirect_uri="https://evil.example/callback")

    assert response.status_code == 400
    assert "location" not in response.headers


def test_loopback_redirect_may_use_any_port_but_nothing_else_may_differ(app: App) -> None:
    client_id = app.register(redirect_uris=["http://127.0.0.1:1234/callback"]).json()["client_id"]

    assert app.authorize(client_id, redirect_uri="http://127.0.0.1:9/callback").is_redirect
    for other in ("http://127.0.0.1:9/other", "http://localhost:9/callback"):
        assert app.authorize(client_id, redirect_uri=other).status_code == 400

    client_id = app.client_id()
    other_port = CALLBACK.replace(".example/", ".example:444/")
    assert app.authorize(client_id, redirect_uri=other_port).status_code == 400


class TestMetadataDocument:
    """Clients that use the URL of their own metadata as client ID, as Claude does."""

    @pytest.fixture(autouse=True)
    def documents(self, monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
        """Redirect URIs by document URL, in place of the network."""
        documents = {DOCUMENT_URL: [CALLBACK]}

        async def fetch(_: CIMDFetcher, url: str) -> CIMDDocument:
            url.encode("ascii")  # The real one fails like this if the hostname is not ASCII.
            if url not in documents:
                raise CIMDFetchError("unreachable")
            return CIMDDocument.model_validate(
                {"client_id": url, "client_name": "Documented", "redirect_uris": documents[url]}
            )

        monkeypatch.setattr(CIMDFetcher, "fetch", fetch)
        return documents

    def test_connects_without_registering(self, make_app: AppFactory) -> None:
        app = make_app(allow_registration=False)

        page = app.http.get(app.approval_url(DOCUMENT_URL))
        assert "<strong>Documented</strong>" in page.text
        assert "Its details come from <strong>client.example</strong>" in page.text
        assert app.call(app.connect(DOCUMENT_URL)["access_token"]).status_code == 200

    def test_redirect_uri_must_be_in_the_document(self, app: App) -> None:
        response = app.authorize(DOCUMENT_URL, redirect_uri="https://evil.example/callback")
        assert response.status_code == 400

    def test_unsafe_redirect_uri_is_refused_even_if_listed(
        self, app: App, documents: dict[str, list[str]]
    ) -> None:
        documents[DOCUMENT_URL] = ["http://client.example/callback"]
        response = app.authorize(DOCUMENT_URL, redirect_uri="http://client.example/callback")
        assert response.status_code == 400

    def test_approved_client_can_refresh_while_its_document_is_unreachable(
        self, app: App, documents: dict[str, list[str]]
    ) -> None:
        tokens = app.connect(DOCUMENT_URL)
        documents.clear()

        assert app.refresh(DOCUMENT_URL, tokens["refresh_token"]).status_code == 200
        assert app.authorize("https://other.example/client.json").status_code == 400

    def test_document_url_that_is_not_ascii_is_refused(self, app: App) -> None:
        assert app.authorize("https://cliënt.example/client.json").status_code == 400

    def test_nothing_is_stored_before_approval(self, app: App) -> None:
        app.approval_url(DOCUMENT_URL)
        assert not Path(app.state_file).exists()

    def test_error_redirect_names_the_issuer(self, app: App) -> None:
        response = app.authorize(DOCUMENT_URL, resource="https://other.example/mcp")
        issuer = app.http.get("/.well-known/oauth-authorization-server").json()["issuer"]
        assert query(response) == {
            "error": "invalid_target",
            "error_description": "resource is not this server",
            "state": "client-state",
            "iss": issuer,
        }
