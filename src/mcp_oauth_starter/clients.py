"""What this server knows about an OAuth client, and where it may send the browser."""

from urllib.parse import urlsplit

from fastmcp.server.auth.cimd import CIMDDocument
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull
from pydantic import AnyUrl

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]"}


def is_loopback(uri: AnyUrl) -> bool:
    return uri.host in LOOPBACK_HOSTS


def is_allowed_redirect(uri: AnyUrl) -> bool:
    """The MCP spec allows HTTPS, or plain HTTP to an app on the user's own machine."""
    if uri.fragment is not None or uri.username or uri.password:
        return False
    return uri.scheme == "https" or (uri.scheme == "http" and is_loopback(uri))


class Client(OAuthClientInformationFull):
    """A public client: it has no secret, and PKCE ties each code to the app that asked for it."""

    @classmethod
    def create(
        cls, client_id: str, name: str | None, redirect_uris: list[AnyUrl], scope: str
    ) -> "Client":
        return cls(
            client_id=client_id,
            client_name=name,
            redirect_uris=redirect_uris,
            scope=scope,
            token_endpoint_auth_method="none",
        )

    @property
    def document_host(self) -> str | None:
        """Where the client's metadata document is published, if its ID is the URL of one."""
        return urlsplit(self.client_id).hostname if self.client_id.startswith("https://") else None

    @classmethod
    def from_document(cls, client_id: str, document: CIMDDocument, scope: str) -> "Client":
        redirect_uris = [AnyUrl(uri) for uri in document.redirect_uris]
        return cls.create(client_id, document.client_name, redirect_uris, scope)

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        """Exact match, except that a loopback redirect may use any port (RFC 8252, section 7.3)."""
        registered = self.redirect_uris or []
        if redirect_uri is None or not any(_same_app(redirect_uri, uri) for uri in registered):
            redirect_uri = super().validate_redirect_uri(redirect_uri)
        if not is_allowed_redirect(redirect_uri):
            raise InvalidRedirectUriError("redirect_uri must use https, or http to this computer")
        return redirect_uri


def _same_app(requested: AnyUrl, registered: AnyUrl) -> bool:
    def without_port(uri: AnyUrl) -> tuple[str | None, ...]:
        return uri.scheme, uri.username, uri.password, uri.host, uri.path, uri.query, uri.fragment

    return is_loopback(registered) and without_port(requested) == without_port(registered)
