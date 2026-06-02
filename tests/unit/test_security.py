import json
import os
import stat

import pytest

from td.security import SecurityError
from td.security import extract_oauth_code
from td.security import secure_write_json
from td.security import validate_rest_url
from td.security import validate_websocket_url


def test_extract_oauth_code_accepts_matching_redirect_with_state():
    redirect_uri = "https://localhost:8443/callback"
    redirect_response = "https://localhost:8443/callback?code=abc123&state=expected"

    assert extract_oauth_code(redirect_response, redirect_uri, expected_state="expected") == "abc123"


@pytest.mark.parametrize(
    "redirect_response",
    [
        "http://localhost:8443/callback?code=abc123&state=expected",
        "https://evil.example/callback?code=abc123&state=expected",
        "https://localhost:8443/other?code=abc123&state=expected",
        "https://localhost:8443/callback?code=abc123&state=wrong",
    ],
)
def test_extract_oauth_code_rejects_mismatched_redirect_parts(redirect_response):
    with pytest.raises(SecurityError):
        extract_oauth_code(
            redirect_response,
            "https://localhost:8443/callback",
            expected_state="expected",
        )


def test_validate_rest_url_allows_schwab_https_api():
    url = "https://api.schwabapi.com/trader/v1/accounts"

    assert validate_rest_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://api.schwabapi.com/trader/v1/accounts",
        "https://example.com/trader/v1/accounts",
        "https://api.schwabapi.com.evil.example/trader/v1/accounts",
    ],
)
def test_validate_rest_url_blocks_non_https_or_non_schwab_urls(url):
    with pytest.raises(SecurityError):
        validate_rest_url(url)


def test_validate_websocket_url_allows_schwab_wss_endpoint():
    url = "wss://streamer.schwabapi.com/ws"

    assert validate_websocket_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "ws://streamer.schwabapi.com/ws",
        "wss://example.com/ws",
        "wss://schwabapi.com.evil.example/ws",
    ],
)
def test_validate_websocket_url_blocks_non_wss_or_non_schwab_urls(url):
    with pytest.raises(SecurityError):
        validate_websocket_url(url)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode assertion")
def test_secure_write_json_writes_token_file_with_owner_only_permissions(tmp_path):
    token_path = tmp_path / "token.json"
    payload = {"access_token": "access", "refresh_token": "refresh"}

    secure_write_json(token_path, payload)

    assert json.loads(token_path.read_text()) == payload
    assert stat.S_IMODE(token_path.stat().st_mode) == 0o600
