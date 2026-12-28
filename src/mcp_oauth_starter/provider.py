"""The OAuth provider: who may connect, what they are issued, and what is remembered.

FastMCP and the MCP SDK already implement the OAuth endpoints, including PKCE and redirect URI
matching. They leave the decisions to a provider class, and this is one for a server whose only
user is its owner. Approving a connection means typing the owner's password.
"""

import hashlib
import hmac
import logging
import math
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import urlencode

from fastmcp.server.auth.auth import AccessToken, OAuthProvider
from fastmcp.server.auth.cimd import CIMDFetcher, CIMDFetchError, CIMDValidationError
from fastmcp.server.auth.handlers.authorize import AuthorizationHandler
from fastmcp.server.auth.redirect_validation import build_client_redirect
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.server.auth.routes import build_metadata, cors_middleware
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import RequestBodyLimitMiddleware
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl, ValidationError
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route, request_response

from mcp_oauth_starter.clients import Client, is_allowed_redirect
from mcp_oauth_starter.memory import ExpiringMap, RateLimiter
from mcp_oauth_starter.pages import approval_page, message_page
from mcp_oauth_starter.storage import Grant, StateFile

logger = logging.getLogger(__name__)

SCOPE = "mcp"
METADATA_PATH = "/.well-known/oauth-authorization-server"

MIN_PASSWORD_LENGTH = 16
PASSWORD_ATTEMPTS_PER_MINUTE = 5
SIGN_IN_SECONDS = 10 * 60
CODE_SECONDS = 60
REFRESH_RETRY_SECONDS = 60
MAX_SIGN_INS = 1000
MAX_UNUSED_CLIENTS = 100
MAX_CLIENT_BYTES = 4096
MAX_FORM_BYTES = 16 * 1024


@dataclass(frozen=True)
class SignIn:
    """A client's request to connect, while the owner is dealing with it in the browser."""

    client: Client
    params: AuthorizationParams


@dataclass(frozen=True)
class Refreshed:
    """The answer to a refresh, and the hash of the refresh token that it replaced."""

    old_token_hash: str
    tokens: OAuthToken
    repeat_until: float


class SingleUserOAuthProvider(OAuthProvider):
    """Pass as `FastMCP(auth=...)`.

    Args:
        base_url: The public URL of the server, without the MCP path. It may contain a path.
        password: What the owner types to approve a connection. At least 16 characters.
        state_file: Where known clients and hashes of issued tokens are kept.
        allow_registration: Also accept clients that register themselves (RFC 7591). Turn this off
            if every client you use identifies itself with a Client ID Metadata Document.
        after_approval: Path of a page of your own to show once the password is accepted. The
            browser arrives with `?session=...`; pass that to `finish_sign_in` when you are done.
        access_token_seconds: Lifetime of an access token.
        refresh_token_seconds: How long a connection may go unused before it needs approval again.
    """

    def __init__(
        self,
        *,
        base_url: str,
        password: str,
        state_file: str | Path,
        allow_registration: bool = True,
        after_approval: str | None = None,
        access_token_seconds: int = 60 * 60,
        refresh_token_seconds: int = 30 * 24 * 60 * 60,
    ) -> None:
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"password must have at least {MIN_PASSWORD_LENGTH} characters")
        self._registration = ClientRegistrationOptions(
            enabled=allow_registration, valid_scopes=[SCOPE], default_scopes=[SCOPE]
        )
        self._revocation = RevocationOptions(enabled=True)
        super().__init__(
            base_url=base_url,
            client_registration_options=self._registration,
            revocation_options=self._revocation,
            required_scopes=[SCOPE],
        )
        self._public_url = AnyHttpUrl(base_url)
        self._password_hash = _sha256(password)
        self._after_approval = after_approval
        self._access_token_seconds = access_token_seconds
        self._refresh_token_seconds = refresh_token_seconds

        self._file = StateFile(Path(state_file))
        self._documents = CIMDFetcher()
        self._attempts = RateLimiter(max_attempts=PASSWORD_ATTEMPTS_PER_MINUTE, seconds=60)
        # Waiting for the password. Whoever started the request knows this key.
        self._pending = ExpiringMap[SignIn](seconds=SIGN_IN_SECONDS, max_items=MAX_SIGN_INS)
        # Password accepted. Only the browser that sent the password learns this key.
        self._approved = ExpiringMap[SignIn](seconds=SIGN_IN_SECONDS, max_items=MAX_SIGN_INS)
        self._codes = ExpiringMap[SignIn](seconds=CODE_SECONDS, max_items=MAX_SIGN_INS)
        # What each connection's last refresh returned, in case the client asks again. Only here,
        # so that no token is ever written to disk.
        self._refreshed: dict[str, Refreshed] = {}

    # Clients

    async def get_client(self, client_id: str) -> Client | None:
        if self._documents.is_cimd_client_id(client_id):
            try:
                document = await self._documents.fetch(client_id)
                return Client.from_document(client_id, document, SCOPE)
            # ValueError: the document is invalid, or its URL has a hostname that is not ASCII.
            except (CIMDFetchError, CIMDValidationError, ValueError) as error:
                # An approved client keeps working while its document is unreachable.
                logger.warning("Could not load client metadata from %s: %s", client_id, error)
        return self._file.state.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        redirect_uris = client_info.redirect_uris or []
        if not redirect_uris or not all(map(is_allowed_redirect, redirect_uris)):
            raise RegistrationError(
                "invalid_redirect_uri",
                "redirect_uris is required, and each must use https, or http to a loopback address",
            )
        client = Client.create(client_info.client_id, client_info.client_name, redirect_uris, SCOPE)
        if len(client.model_dump_json()) > MAX_CLIENT_BYTES:
            raise RegistrationError("invalid_client_metadata", "client metadata is too large")

        # The SDK sends client_info back to the client, so this is how it learns it has no secret.
        client_info.token_endpoint_auth_method = "none"
        client_info.client_secret = None
        client_info.client_secret_expires_at = None

        self._forget_unused_clients(keep=MAX_UNUSED_CLIENTS - 1)
        self._file.state.clients[client.client_id] = client
        self._file.save()

    def _forget_unused_clients(self, keep: int) -> None:
        """Anyone can register, so bound the clients that were never approved, oldest first."""
        in_use = {grant.client_id for grant in self._file.state.grants.values()}
        unused = [client_id for client_id in self._file.state.clients if client_id not in in_use]
        for client_id in unused[: max(0, len(unused) - keep)]:
            del self._file.state.clients[client_id]

    # Approval

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        """Send the browser to the approval page. The SDK has validated the request by now."""
        if params.resource is not None and not self._is_this_server(params.resource):
            raise AuthorizeError("invalid_target", "resource is not this server")
        key = self._pending.add(SignIn(cast(Client, client), params))
        return self._url("/approve", request=key)

    async def _approve(self, request: Request) -> Response:
        key = request.query_params.get("request", "")
        sign_in = self._pending.get(key)
        if sign_in is None:
            return _expired_page()

        def page(error: str | None = None, status_code: int = 200) -> Response:
            return approval_page(
                self._public_url.host or "",
                sign_in.client,
                sign_in.params.redirect_uri,
                error=error,
                status_code=status_code,
            )

        if request.method != "POST":
            return page()

        # The address of the TCP peer. Forwarded headers count only if the ASGI server was told
        # which proxy to trust, in which case it has already replaced this address.
        address = request.client.host if request.client else ""
        if not self._attempts.allow(address):
            return page("Too many attempts. Wait a minute and try again.", 429)
        password = (await request.form()).get("password")
        if not isinstance(password, str) or not self._is_password(password):
            return page("That is not the approval password.", 403)

        if self._pending.pop(key) is None:
            return _expired_page()
        session = self._approved.add(sign_in)
        if self._after_approval is None:
            return self.finish_sign_in(session)
        return RedirectResponse(self._url(self._after_approval, session=session), 303)

    def approved_sign_in(self, session: str) -> SignIn | None:
        """Look up a sign-in the owner has approved. Check this in every `after_approval` route."""
        return self._approved.get(session)

    def finish_sign_in(self, session: str) -> Response:
        """Send the browser back to the client with an authorization code. Works once."""
        sign_in = self._approved.pop(session)
        if sign_in is None:
            return _expired_page()
        response = {"code": self._codes.add(sign_in)}
        if sign_in.params.state is not None:
            response["state"] = sign_in.params.state
        url = build_client_redirect(
            str(sign_in.params.redirect_uri), response, iss=str(self.issuer_url)
        )
        # 303, so that the browser cannot repeat the form, password included, at the client.
        return RedirectResponse(url, 303, {"Cache-Control": "no-store"})

    def _is_password(self, password: str) -> bool:
        return hmac.compare_digest(_sha256(password), self._password_hash)

    # Tokens
    #
    # A grant is one approved connection. Its ID is derived from the authorization code and is the
    # first part of each of its tokens, so a code or refresh token that is presented again after it
    # was used still leads to the grant it belonged to, and the grant can be revoked.
    #
    # Two uses of a replaced refresh token are no sign of theft. A client that never received the
    # new tokens, because it gave up waiting for them, only has the old one. So that one works until
    # a new token is used. And a client that refreshes twice at once gets the same answer twice.

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        sign_in = self._codes.get(authorization_code)
        if sign_in is None:
            self._revoke_replayed(_grant_id(authorization_code), client)
            return None
        return AuthorizationCode(
            code=authorization_code,
            client_id=sign_in.client.client_id,
            redirect_uri=sign_in.params.redirect_uri,
            redirect_uri_provided_explicitly=sign_in.params.redirect_uri_provided_explicitly,
            code_challenge=sign_in.params.code_challenge,
            scopes=[SCOPE],
            expires_at=math.inf,  # self._codes drops expired codes
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        sign_in = self._codes.pop(authorization_code.code)
        if sign_in is None:
            raise TokenError("invalid_grant", "authorization code was already used")
        self._file.state.clients[sign_in.client.client_id] = sign_in.client
        return self._issue_tokens(_grant_id(authorization_code.code), sign_in.client.client_id)

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        grant_id, _, rest = refresh_token.partition(".")
        grant = self._file.state.grants.get(grant_id)
        # The SDK also asks about access tokens here, when a client revokes one. An old access
        # token is no sign of theft, so it must not get as far as the replay check.
        if grant is None or grant.client_id != client.client_id or not rest.startswith("refresh."):
            return None
        token_hash = _sha256(refresh_token)
        if (
            not hmac.compare_digest(token_hash, grant.refresh_token_hash)
            and not hmac.compare_digest(token_hash, grant.replaced_refresh_token_hash or "")
            and self._repeated_refresh(grant_id, token_hash) is None
        ):
            self._revoke_replayed(grant_id, client)
            return None
        if grant.refresh_expires_at <= time.time():
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=grant.client_id,
            scopes=[SCOPE],
            expires_at=grant.refresh_expires_at,
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        grant_id = refresh_token.token.partition(".")[0]
        token_hash = _sha256(refresh_token.token)
        repeated = self._repeated_refresh(grant_id, token_hash)
        if repeated is not None:
            return repeated
        if await self.load_refresh_token(client, refresh_token.token) is None:
            raise TokenError("invalid_grant", "refresh token was already used")
        tokens = self._issue_tokens(grant_id, refresh_token.client_id, replaces=token_hash)
        self._refreshed[grant_id] = Refreshed(
            old_token_hash=token_hash,
            tokens=tokens,
            repeat_until=time.monotonic() + REFRESH_RETRY_SECONDS,
        )
        return tokens

    def _repeated_refresh(self, grant_id: str, token_hash: str) -> OAuthToken | None:
        """What this token was exchanged for, if it was the last one replaced, moments ago."""
        now = time.monotonic()
        for key in [key for key, last in self._refreshed.items() if last.repeat_until <= now]:
            del self._refreshed[key]
        last = self._refreshed.get(grant_id)
        if last is None or not hmac.compare_digest(token_hash, last.old_token_hash):
            return None
        return last.tokens

    async def load_access_token(self, token: str) -> AccessToken | None:
        grant = self._file.state.grants.get(token.partition(".")[0])
        if (
            grant is None
            or not hmac.compare_digest(_sha256(token), grant.access_token_hash)
            or grant.access_expires_at <= time.time()
        ):
            return None
        if grant.replaced_refresh_token_hash is not None:
            # The client has its new tokens, so from here on only a thief would use the old one.
            grant.replaced_refresh_token_hash = None
            self._file.save()
        return AccessToken(
            token=token,
            client_id=grant.client_id,
            scopes=[SCOPE],
            expires_at=grant.access_expires_at,
            resource=str(self._resource_url),
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        self._revoke(token.token.partition(".")[0])

    def _issue_tokens(
        self, grant_id: str, client_id: str, replaces: str | None = None
    ) -> OAuthToken:
        """Replace whatever tokens the grant had before."""
        now = int(time.time())
        access_token = f"{grant_id}.access.{secrets.token_urlsafe(32)}"
        refresh_token = f"{grant_id}.refresh.{secrets.token_urlsafe(32)}"
        grants = self._file.state.grants
        for expired in [key for key, grant in grants.items() if grant.refresh_expires_at <= now]:
            del grants[expired]
        grants[grant_id] = Grant(
            client_id=client_id,
            access_token_hash=_sha256(access_token),
            access_expires_at=now + self._access_token_seconds,
            refresh_token_hash=_sha256(refresh_token),
            refresh_expires_at=now + self._refresh_token_seconds,
            replaced_refresh_token_hash=replaces,
        )
        self._file.save()
        return OAuthToken(
            access_token=access_token,
            expires_in=self._access_token_seconds,
            refresh_token=refresh_token,
            scope=SCOPE,
        )

    def _revoke_replayed(self, grant_id: str, client: OAuthClientInformationFull) -> None:
        """A used code or token came back, so someone has a copy. Trust neither holder."""
        grant = self._file.state.grants.get(grant_id)
        if grant is not None and grant.client_id == client.client_id:
            logger.warning("Used credential presented again; revoking client %s", client.client_id)
            self._revoke(grant_id)

    def _revoke(self, grant_id: str) -> None:
        self._refreshed.pop(grant_id, None)
        if self._file.state.grants.pop(grant_id, None) is not None:
            self._file.save()

    # Routes

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        """FastMCP's OAuth routes, with metadata that describes this provider, and `/approve`."""
        routes = super().get_routes(mcp_path)
        replaced = {METADATA_PATH, "/authorize"}

        metadata = build_metadata(self._public_url, None, self._registration, self._revocation)
        metadata.issuer = cast(AnyHttpUrl, self.issuer_url)
        metadata.token_endpoint_auth_methods_supported = ["none"]
        metadata.revocation_endpoint_auth_methods_supported = ["none"]
        metadata.client_id_metadata_document_supported = True
        metadata.authorization_response_iss_parameter_supported = True
        metadata_endpoint = cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"])
        # RFC 8414 puts the path of the issuer after the well-known part, not before it.
        metadata_paths = {METADATA_PATH, METADATA_PATH + (self._public_url.path or "").rstrip("/")}

        # This subclass of the SDK's handler adds `iss` to error responses (RFC 9207).
        authorize = AuthorizationHandler(provider=self, base_url=self._public_url)
        return [
            *(route for route in routes if route.path not in replaced),
            *(
                Route(path, metadata_endpoint, methods=["GET", "OPTIONS"])
                for path in sorted(metadata_paths)
            ),
            _form_route("/authorize", authorize.handle),
            _form_route("/approve", self._approve),
        ]

    def _url(self, path: str, **query: str) -> str:
        return f"{str(self._public_url).rstrip('/')}{path}?{urlencode(query)}"

    def _is_this_server(self, resource: str) -> bool:
        try:
            requested = str(AnyHttpUrl(resource))
        except ValidationError:
            return False
        return requested.rstrip("/") == str(self._resource_url).rstrip("/")


def _form_route(path: str, handler: Callable[[Request], Awaitable[Response]]) -> Route:
    endpoint = RequestBodyLimitMiddleware(request_response(handler), MAX_FORM_BYTES)
    return Route(path, endpoint, methods=["GET", "POST"])


def _sha256(value: str) -> str:
    # surrogatepass: a password from a form can be any string, and encoding it must not fail.
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _grant_id(authorization_code: str) -> str:
    return _sha256(authorization_code)[:32]


def _expired_page() -> Response:
    return message_page(
        "This sign-in has expired", "Go back to your app and connect again.", status_code=400
    )
