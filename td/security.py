import json
import os
import pathlib
import urllib.parse

from typing import Any


SENSITIVE_KEYS = {
    "access_token",
    "refresh_token",
    "authorization",
    "code",
    "password",
    "secret",
    "app_secret",
}


class SecurityError(ValueError):
    """Raised when a runtime safety guard blocks an unsafe operation."""


def redact_sensitive(value: Any) -> Any:
    """Return a copy of value with likely credentials redacted."""

    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                redacted[key] = "<redacted>"
            else:
                redacted[key] = redact_sensitive(item)
        return redacted

    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]

    return value


def secure_write_json(file_path: pathlib.Path, payload: dict, indent: int = 4) -> None:
    """Write credential JSON with owner-only permissions where supported."""

    path = pathlib.Path(file_path)
    if path.is_symlink():
        raise SecurityError("Refusing to write credentials through a symlink: {}".format(path))
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w") as json_file:
            json.dump(obj=payload, fp=json_file, indent=indent)
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def validate_rest_url(url: str) -> str:
    """Allow only Schwab's HTTPS REST API host."""

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "api.schwabapi.com":
        raise SecurityError("Blocked REST request to non-Schwab API host: {}".format(url))
    return url


def validate_websocket_url(url: str) -> str:
    """Allow only TLS websocket endpoints on Schwab-owned domains."""

    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    allowed_host = host == "schwabapi.com" or host.endswith(".schwabapi.com")
    allowed_host = allowed_host or host == "schwab.com" or host.endswith(".schwab.com")
    if parsed.scheme != "wss" or not allowed_host:
        raise SecurityError("Blocked websocket connection to non-Schwab host: {}".format(url))
    return url


def extract_oauth_code(redirect_response: str, expected_redirect_uri: str, expected_state: str = None) -> str:
    """Extract and validate an OAuth code from the redirected URL."""

    parsed_response = urllib.parse.urlparse(redirect_response)
    parsed_expected = urllib.parse.urlparse(expected_redirect_uri)

    if parsed_response.scheme != parsed_expected.scheme:
        raise SecurityError("OAuth redirect scheme did not match configured redirect URI.")
    if parsed_response.netloc != parsed_expected.netloc:
        raise SecurityError("OAuth redirect host did not match configured redirect URI.")
    if parsed_response.path != parsed_expected.path:
        raise SecurityError("OAuth redirect path did not match configured redirect URI.")

    query_values = urllib.parse.parse_qs(parsed_response.query)
    if expected_state is not None:
        states = query_values.get("state")
        if not states or states[0] != expected_state:
            raise SecurityError("OAuth redirect state did not match the expected value.")

    codes = query_values.get("code")
    if not codes or not codes[0]:
        raise SecurityError("OAuth redirect did not contain an authorization code.")

    return codes[0]
