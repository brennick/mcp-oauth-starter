import json
import stat
from pathlib import Path

import pytest
from conftest import AppFactory, Clock
from harness import App, query


@pytest.fixture
def client_id(app: App) -> str:
    return app.client_id()


@pytest.fixture
def code(app: App, client_id: str) -> str:
    return query(app.approve(app.approval_url(client_id)))["code"]


def test_access_token_opens_the_mcp_endpoint(app: App, client_id: str) -> None:
    tokens = app.connect(client_id)

    assert app.call(tokens["access_token"]).status_code == 200
    assert app.call(tokens["access_token"] + "x").status_code == 401
    assert app.call(tokens["refresh_token"]).status_code == 401
    assert app.call(None).status_code == 401


@pytest.mark.parametrize("method", ["plain", "S512"])
def test_only_s256_pkce_is_accepted(app: App, client_id: str, method: str) -> None:
    response = app.authorize(client_id, code_challenge_method=method)

    assert query(response)["error"] == "invalid_request"


def test_omitted_pkce_method_does_not_mean_plain(app: App, client_id: str) -> None:
    url = app.approval_url(client_id, code_challenge="x" * 43, code_challenge_method=None)
    code = query(app.approve(url))["code"]

    assert app.exchange(client_id, code, code_verifier="x" * 43).json()["error"] == "invalid_grant"


def test_pkce_challenge_is_required(app: App, client_id: str) -> None:
    assert query(app.authorize(client_id, code_challenge=None))["error"] == "invalid_request"


@pytest.mark.parametrize(
    "change",
    [{"code_verifier": "w" * 64}, {"redirect_uri": "https://client.example/other"}],
)
def test_code_is_bound_to_its_request(
    app: App, client_id: str, code: str, change: dict[str, str]
) -> None:
    assert app.exchange(client_id, code, **change).is_client_error


def test_code_is_bound_to_its_client(app: App, client_id: str, code: str) -> None:
    assert app.exchange(app.client_id(), code).json()["error"] == "invalid_grant"
    assert app.exchange(client_id, code).status_code == 200


def test_replayed_code_revokes_the_tokens_it_produced(app: App, client_id: str, code: str) -> None:
    tokens = app.exchange(client_id, code).json()

    assert app.exchange(client_id, code).json()["error"] == "invalid_grant"

    assert app.call(tokens["access_token"]).status_code == 401
    assert app.refresh(client_id, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_another_client_cannot_revoke_by_replaying(app: App, client_id: str, code: str) -> None:
    tokens = app.exchange(client_id, code).json()

    app.exchange(app.client_id(), code)

    assert app.call(tokens["access_token"]).status_code == 200


def test_refresh_replaces_both_tokens(app: App, client_id: str) -> None:
    old = app.connect(client_id)
    new = app.refresh(client_id, old["refresh_token"]).json()

    assert app.call(new["access_token"]).status_code == 200
    assert app.call(old["access_token"]).status_code == 401
    assert app.refresh(client_id, new["refresh_token"]).status_code == 200


def test_refreshing_twice_at_once_returns_the_same_tokens(
    app: App, clock: Clock, client_id: str
) -> None:
    old = app.connect(client_id)
    new = app.refresh(client_id, old["refresh_token"]).json()

    clock.advance(seconds=55)
    assert app.refresh(client_id, old["refresh_token"]).json() == new

    assert app.call(new["access_token"]).status_code == 200
    assert app.refresh(client_id, new["refresh_token"]).status_code == 200


def test_client_that_never_got_its_new_tokens_can_try_again(
    make_app: AppFactory, clock: Clock
) -> None:
    app = make_app()
    client_id = app.client_id()
    old = app.connect(client_id)

    for _ in range(2):
        assert app.refresh(client_id, old["refresh_token"]).status_code == 200, "never arrives"
        clock.advance(minutes=15)
        app = make_app()
    new = app.refresh(client_id, old["refresh_token"]).json()

    assert app.call(new["access_token"]).status_code == 200
    app = make_app()
    assert app.refresh(client_id, old["refresh_token"]).json()["error"] == "invalid_grant"
    assert app.call(new["access_token"]).status_code == 401


def test_refreshing_with_the_new_token_also_retires_the_old_one(
    app: App, clock: Clock, client_id: str
) -> None:
    first = app.connect(client_id)
    second = app.refresh(client_id, first["refresh_token"]).json()
    app.refresh(client_id, second["refresh_token"])

    clock.advance(seconds=61)
    assert app.refresh(client_id, first["refresh_token"]).json()["error"] == "invalid_grant"


def test_tokens_that_were_replaced_unused_revoke_the_connection(
    app: App, clock: Clock, client_id: str
) -> None:
    old = app.connect(client_id)
    stolen = app.refresh(client_id, old["refresh_token"]).json()
    clock.advance(seconds=61)
    new = app.refresh(client_id, old["refresh_token"]).json()

    assert app.call(stolen["access_token"]).status_code == 401
    assert app.refresh(client_id, stolen["refresh_token"]).json()["error"] == "invalid_grant"

    assert app.call(new["access_token"]).status_code == 401


def test_replayed_refresh_token_revokes_the_connection(
    app: App, clock: Clock, client_id: str
) -> None:
    old = app.connect(client_id)
    new = app.refresh(client_id, old["refresh_token"]).json()
    assert app.call(new["access_token"]).status_code == 200
    other = app.connect(client_id)

    clock.advance(seconds=61)
    assert app.refresh(client_id, old["refresh_token"]).json()["error"] == "invalid_grant"

    assert app.call(new["access_token"]).status_code == 401
    assert app.refresh(client_id, new["refresh_token"]).json()["error"] == "invalid_grant"
    assert app.call(other["access_token"]).status_code == 200


def test_only_the_last_replaced_refresh_token_may_be_repeated(app: App, client_id: str) -> None:
    first = app.connect(client_id)
    second = app.refresh(client_id, first["refresh_token"]).json()
    third = app.refresh(client_id, second["refresh_token"]).json()

    assert app.refresh(client_id, first["refresh_token"]).json()["error"] == "invalid_grant"

    assert app.call(third["access_token"]).status_code == 401


def test_revoked_connection_cannot_be_brought_back_by_repeating_a_refresh(
    app: App, client_id: str
) -> None:
    old = app.connect(client_id)
    new = app.refresh(client_id, old["refresh_token"]).json()

    app.http.post("/revoke", data={"client_id": client_id, "token": new["refresh_token"]})

    assert app.refresh(client_id, old["refresh_token"]).json()["error"] == "invalid_grant"


def test_another_client_cannot_repeat_a_refresh(app: App, client_id: str) -> None:
    old = app.connect(client_id)
    new = app.refresh(client_id, old["refresh_token"]).json()

    assert app.refresh(app.client_id(), old["refresh_token"]).json()["error"] == "invalid_grant"

    assert app.call(new["access_token"]).status_code == 200


def test_another_client_can_neither_use_nor_revoke_a_refresh_token(
    app: App, client_id: str
) -> None:
    tokens = app.connect(client_id)
    other = app.client_id()

    assert app.refresh(other, tokens["refresh_token"]).is_client_error
    for token in (tokens["access_token"], tokens["refresh_token"]):
        app.http.post("/revoke", data={"client_id": other, "token": token})

    assert app.call(tokens["access_token"]).status_code == 200
    assert app.refresh(client_id, tokens["refresh_token"]).status_code == 200


def test_code_lasts_a_minute(app: App, clock: Clock, client_id: str) -> None:
    in_time, too_late = (query(app.approve(app.approval_url(client_id)))["code"] for _ in range(2))

    clock.advance(seconds=55)
    assert app.exchange(client_id, in_time).status_code == 200
    clock.advance(seconds=10)
    assert app.exchange(client_id, too_late).json()["error"] == "invalid_grant"


def test_access_token_lasts_an_hour(app: App, clock: Clock, client_id: str) -> None:
    tokens = app.connect(client_id)
    assert tokens["expires_in"] == 3600

    clock.advance(minutes=59)
    assert app.call(tokens["access_token"]).status_code == 200
    clock.advance(minutes=2)
    assert app.call(tokens["access_token"]).status_code == 401
    assert app.refresh(client_id, tokens["refresh_token"]).status_code == 200


def test_connection_lasts_30_days_from_its_last_refresh(
    app: App, clock: Clock, client_id: str
) -> None:
    tokens = app.connect(client_id)

    for _ in range(2):
        clock.advance(days=29)
        tokens = app.refresh(client_id, tokens["refresh_token"]).json()
    clock.advance(days=31)
    assert app.refresh(client_id, tokens["refresh_token"]).json()["error"] == "invalid_grant"

    app.connect(client_id)
    assert len(json.loads(app.state_file.read_text())["grants"]) == 1, "expired ones are removed"


def test_lifetimes_can_be_changed(make_app: AppFactory, clock: Clock) -> None:
    app = make_app(access_token_seconds=60, refresh_token_seconds=120)
    client_id = app.client_id()
    tokens = app.connect(client_id)

    clock.advance(seconds=61)
    assert app.call(tokens["access_token"]).status_code == 401
    clock.advance(seconds=60)
    assert app.refresh(client_id, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_client_can_revoke_its_connection(app: App, client_id: str) -> None:
    tokens = app.connect(client_id)

    form = {"client_id": client_id, "token": tokens["refresh_token"]}
    assert app.http.post("/revoke", data=form).status_code == 200

    assert app.call(tokens["access_token"]).status_code == 401


def test_client_can_revoke_an_old_access_token_and_stay_connected(app: App, client_id: str) -> None:
    old = app.connect(client_id)
    new = app.refresh(client_id, old["refresh_token"]).json()

    app.http.post("/revoke", data={"client_id": client_id, "token": old["access_token"]})

    assert app.call(new["access_token"]).status_code == 200


def test_token_responses_are_not_cached(app: App, client_id: str, code: str) -> None:
    assert app.exchange(client_id, "wrong").headers["cache-control"] == "no-store"
    assert app.exchange(client_id, code).headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    ("resource", "accepted"),
    [
        (None, True),
        ("https://MCP.example.com/mcp/", True),
        ("https://mcp.example.com/other", False),
        ("https://other.example/mcp", False),
        ("not a url", False),
    ],
)
def test_tokens_are_only_issued_for_this_server(
    app: App, client_id: str, resource: str | None, accepted: bool
) -> None:
    response = app.authorize(client_id, resource=resource)

    assert (query(response).get("error") == "invalid_target") is not accepted


def test_connections_survive_a_restart(make_app: AppFactory) -> None:
    before = make_app()
    client_id = before.client_id()
    tokens = before.connect(client_id)

    after = make_app()

    assert after.call(tokens["access_token"]).status_code == 200
    assert after.refresh(client_id, tokens["refresh_token"]).status_code == 200


def test_state_file_is_private_and_holds_no_tokens(app: App, client_id: str) -> None:
    tokens = app.connect(client_id)

    assert stat.S_IMODE(app.state_file.stat().st_mode) == 0o600
    content = app.state_file.read_text()
    assert tokens["access_token"] not in content
    assert tokens["refresh_token"] not in content
    assert [path.name for path in app.state_file.parent.iterdir()] == [app.state_file.name]


def test_damaged_state_file_stops_the_server(make_app: AppFactory, tmp_path: Path) -> None:
    (tmp_path / "oauth.json").write_text("{")

    with pytest.raises(ValueError, match="Invalid JSON"):
        make_app()
