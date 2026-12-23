import time
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from harness import App

from mcp_oauth_starter import memory, provider

AppFactory = Callable[..., App]


@pytest.fixture
def make_app(tmp_path: Path) -> Iterator[AppFactory]:
    """Build a FastMCP server protected by the provider. Keyword arguments go to the provider."""
    apps: list[App] = []

    def make(**settings: Any) -> App:
        app = App(state_file=tmp_path / "oauth.json", **settings)
        app.http.__enter__()
        apps.append(app)
        return app

    yield make
    for app in apps:
        app.http.__exit__(None, None, None)


class Clock:
    """The time as the provider sees it, which a test can move forward."""

    def __init__(self) -> None:
        self._ahead = 0.0

    def advance(self, *, days: float = 0, minutes: float = 0, seconds: float = 0) -> None:
        self._ahead += timedelta(days=days, minutes=minutes, seconds=seconds).total_seconds()

    def time(self) -> float:
        return time.time() + self._ahead

    def monotonic(self) -> float:
        return time.monotonic() + self._ahead


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(provider, "time", clock)
    monkeypatch.setattr(memory, "time", clock)
    return clock


@pytest.fixture
def app(make_app: AppFactory) -> App:
    return make_app()
