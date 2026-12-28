"""State that has to survive a restart: known clients and the connections the owner approved."""

import os
import tempfile
from pathlib import Path

from pydantic import BaseModel

from mcp_oauth_starter.clients import Client


class Grant(BaseModel):
    """One approved connection. Only hashes of its tokens are kept."""

    client_id: str
    access_token_hash: str
    access_expires_at: int
    refresh_token_hash: str
    refresh_expires_at: int
    # The refresh token before this one, until the client uses a token that replaced it.
    replaced_refresh_token_hash: str | None = None


class State(BaseModel):
    clients: dict[str, Client] = {}
    grants: dict[str, Grant] = {}


class StateFile:
    """A JSON file, readable only by its owner and replaced atomically on every save.

    One process owns the file. Running several workers against it would lose writes.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self.state = State.model_validate_json(path.read_bytes()) if path.exists() else State()

    def save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # mkstemp creates the file with mode 0600, so its contents are never readable by others.
        descriptor, temporary = tempfile.mkstemp(dir=self._path.parent, prefix=".oauth-")
        try:
            with os.fdopen(descriptor, "w") as file:
                file.write(self.state.model_dump_json(indent=2, exclude_none=True))
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self._path)
        except BaseException:
            os.unlink(temporary)
            raise
