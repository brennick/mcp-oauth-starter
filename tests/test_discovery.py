import pytest
from conftest import AppFactory
from harness import PUBLIC_URL, App

METADATA = "/.well-known/oauth-authorization-server"


def test_unauthenticated_call_points_at_the_resource_metadata(app: App) -> None:
    response = app.call(None)

    assert response.status_code == 401
    location = f"{PUBLIC_URL}/.well-known/oauth-protected-resource/mcp"
    assert f'resource_metadata="{location}"' in response.headers["www-authenticate"]
    metadata = app.http.get(location).json()
    assert metadata["resource"] == f"{PUBLIC_URL}/mcp"
    assert metadata["authorization_servers"] == [app.http.get(METADATA).json()["issuer"]]


def test_server_metadata_describes_what_the_provider_supports(app: App) -> None:
    metadata = app.http.get(METADATA).json()

    assert metadata["authorization_endpoint"] == f"{PUBLIC_URL}/authorize"
    assert metadata["token_endpoint"] == f"{PUBLIC_URL}/token"
    assert metadata["registration_endpoint"] == f"{PUBLIC_URL}/register"
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert metadata["token_endpoint_auth_methods_supported"] == ["none"]
    assert metadata["client_id_metadata_document_supported"] is True
    assert metadata["authorization_response_iss_parameter_supported"] is True


def test_urls_come_from_configuration_not_from_request_headers(app: App) -> None:
    forged = {
        "Host": "evil.example",
        "X-Forwarded-Host": "evil.example",
        "X-Forwarded-Proto": "http",
        "X-Forwarded-Prefix": "/evil",
    }

    assert app.http.get(METADATA, headers=forged).json() == app.http.get(METADATA).json()
    challenge = app.http.post("/mcp", headers=forged).headers["www-authenticate"]
    assert "evil" not in challenge
    assert PUBLIC_URL in challenge


def test_unknown_discovery_urls_are_missing_rather_than_unauthorized(app: App) -> None:
    # Clients probe several well-known URLs. A 401 here makes some of them give up.
    assert app.http.get("/.well-known/openid-configuration").status_code == 404


def test_server_works_under_a_path_of_a_gateway(make_app: AppFactory) -> None:
    app = make_app(path="/dice")

    challenge = app.call(None).headers["www-authenticate"]
    location = f"{PUBLIC_URL}/.well-known/oauth-protected-resource/dice/mcp"
    assert f'resource_metadata="{location}"' in challenge
    resource = app.http.get(location).json()
    assert resource["resource"] == f"{PUBLIC_URL}/dice/mcp"
    assert resource["authorization_servers"] == [f"{PUBLIC_URL}/dice"]

    metadata = app.http.get(f"{PUBLIC_URL}{METADATA}/dice").json()
    assert metadata["issuer"] == f"{PUBLIC_URL}/dice"
    assert metadata["token_endpoint"] == f"{PUBLIC_URL}/dice/token"

    client_id = app.client_id()
    assert app.approval_url(client_id).startswith(f"{PUBLIC_URL}/dice/approve?")
    assert app.call(app.connect(client_id)["access_token"]).status_code == 200


def test_public_url_must_use_https(make_app: AppFactory) -> None:
    with pytest.raises(ValueError, match="must be HTTPS"):
        make_app(base_url="http://mcp.example.com")
