import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import anyio
import pytest
from mcp import Client as McpClient

from suspicious_mcp.client import ApiError, Client
from suspicious_mcp.server import build
from tests import fixtures as f

KEY = "0123456789abcdef" * 4
ANSWERS = {
    "/api/auth/me/": (200, {"read_only_key": True, "email": f.REPORTER}),
    "/api/investigations/": (200, f.SEARCH),
    "/api/investigations/7/": (200, f.DETAIL),
    "/api/investigations/7/findings/": (200, f.FINDINGS),
    "/api/campaigns/summary/": (200, f.SUMMARY),
    "/api/campaigns/261220-ab12c/": (200, f.CAMPAIGN),
    "/api/investigations/8/": (403, {"detail": "SECRET"}),
    "/api/investigations/9/": (302, {}),
    "/api/investigations/10/": (200, "not an object"),
}


class Handler(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        self.seen.append((self.path, self.headers.get("Authorization")))
        status, body = ANSWERS.get(self.path.split("?")[0], (404, {}))
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/api/auth/me/")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Handler.seen.clear()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def call(url, tool, args):
    async def run():
        async with McpClient(build(Client(url, KEY))) as client:
            return await client.call_tool(tool, args)

    return anyio.run(run)


def output(result):
    return "".join(c.text for c in result.content)


def test_the_four_tools_answer_without_secrets(url):
    for tool, args in (("search_cases", {"query": "evil & co"}), ("get_case", {"case_id": 7}),
                       ("list_campaigns", {}), ("get_campaign", {"ref": "261220-ab12c"})):
        result = call(url, tool, args)
        assert not result.is_error, output(result)
        assert result.structured_content["notice"] == json.loads(output(result))["notice"]
        assert "secret" not in (output(result) + json.dumps(result.structured_content)).lower()
    assert Handler.seen[0] == ("/api/investigations/?search=evil+%26+co&page=1", f"Token {KEY}")


@pytest.mark.parametrize("case_id,message", [(8, "may not"), (9, "redirect"), (10, "not the expected"),
                                             (11, "Not found")])
def test_errors_are_one_line_and_hold_no_key_or_answer(url, case_id, message):
    result = call(url, "get_case", {"case_id": case_id})
    assert result.is_error and message in output(result), output(result)
    assert KEY not in output(result) and "SECRET" not in output(result) and "\n" not in output(result)


def test_a_redirect_is_not_followed(url):
    call(url, "get_case", {"case_id": 9})
    assert [path for path, _ in Handler.seen] == ["/api/investigations/9/"]


@pytest.mark.parametrize("ref", ["../profile", "..", "a/b", "a?x=1", ""])
def test_a_campaign_reference_cannot_change_the_path(url, ref):
    assert call(url, "get_campaign", {"ref": ref}).is_error
    assert Handler.seen == []


def test_a_key_that_can_write_stops_the_start(url, monkeypatch):
    Client(url, KEY).check_read_only()
    for me in ({"read_only_key": False}, {}, {"read_only_key": "true"}):
        monkeypatch.setitem(ANSWERS, "/api/auth/me/", (200, me))
        with pytest.raises(ApiError, match="Read only"):
            Client(url, KEY).check_read_only()


@pytest.mark.parametrize("bad", ["http://suspicious.corp.example", "ftp://localhost", "https://user:pw@h.example",
                                 "https://h.example/?x=1", "", "https://[bad"])
def test_an_unsafe_address_is_refused(bad):
    with pytest.raises(ApiError):
        Client(bad, KEY)


@pytest.mark.parametrize("key", ["", "abc\ndef", "clé" * 8, "a b"])
def test_a_malformed_key_is_refused_without_being_printed(key):
    with pytest.raises(ApiError) as error:
        Client("https://h.example", key)
    assert not key or key not in str(error.value)


def test_an_unreachable_server_is_named():
    with pytest.raises(ApiError, match="could not be reached"):
        Client("http://127.0.0.1:1", KEY).check_read_only()


def test_certificates_are_always_checked():
    import ssl

    context = Client("https://h.example", KEY).context
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_the_command_exits_with_one_line_on_a_write_key(url, monkeypatch):
    from suspicious_mcp.server import main

    monkeypatch.setitem(ANSWERS, "/api/auth/me/", (200, {"read_only_key": False}))
    monkeypatch.setenv("SUSPICIOUS_URL", url)
    monkeypatch.setenv("SUSPICIOUS_API_KEY", KEY + "\n")
    with pytest.raises(SystemExit) as stop:
        main()
    assert "This key can write" in str(stop.value) and KEY not in str(stop.value)
