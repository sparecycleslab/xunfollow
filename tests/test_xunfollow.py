# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Spare Cycles Lab <sparecycleslab@gmail.com>
# Author: Spare Cycles Lab <sparecycleslab@gmail.com>
"""Offline tests for X Unfollow (xunfollow.py). A local mock X API server is used; no real X request is ever sent."""
import base64
import contextlib
import csv
import hashlib
import io
import json
import os
import py_compile
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOL))
import xunfollow as xu  # noqa: E402

os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
ME = {"id": "1234567890123456789", "username": "test_owner", "name": "Test Owner"}  # fake account
FRIEND = {"user_id": "999000001", "username": "protected_demo", "note": "A friend"}
CLIENT_ID = "TESTCLIENTID_abc123"
CLIENT_SECRET = "TESTSECRET_zzz_987654"
ACCESS1, REFRESH1 = "ACCESS_TOKEN_ONE_aaaaaaaa", "REFRESH_TOKEN_ONE_bbbbbbbb"
ACCESS2, REFRESH2 = "ACCESS_TOKEN_TWO_cccccccc", "REFRESH_TOKEN_TWO_dddddddd"
UNFOLLOW_CSV = TOOL / "data" / "unfollow.csv"
HEADER = ["cleanup_status", "user_id", "handle", "name", "profile_url", "disposition", "category", "reason"]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class MockX:
    """Scriptable fake of the X API endpoints this tool uses."""

    def __init__(self):
        self.requests = []
        self.codes = {}  # code -> (code_challenge, redirect_uri)
        self.valid_tokens = {ACCESS1}
        self.me = dict(ME)
        self.me_script = []      # list of (status, body) consumed first
        self.delete_script = []  # list of (status, body, headers) consumed first
        self.token_script = []
        self.token_counter = 0
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, body, headers=None):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for k, v in (headers or {}).items():
                    self.send_header(k, str(v))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _record(self, body=b""):
                mock.requests.append({"method": self.command, "path": self.path,
                                      "headers": {k.lower(): v for k, v in self.headers.items()},
                                      "body": body.decode()})

            def _authed(self):
                a = self.headers.get("Authorization", "")
                return a.startswith("Bearer ") and a[7:] in mock.valid_tokens

            def do_GET(self):
                self._record()
                if self.path == "/2/users/me":
                    if mock.me_script:
                        st, body = mock.me_script.pop(0)
                        return self._send(st, body)
                    if not self._authed():
                        return self._send(401, {"title": "Unauthorized", "type": "about:blank", "status": 401,
                                                "detail": "Unauthorized"})
                    return self._send(200, {"data": mock.me})
                self._send(404, {"title": "Not Found"})

            def do_DELETE(self):
                self._record()
                parts = self.path.split("/")
                if len(parts) == 6 and parts[1:3] == ["2", "users"] and parts[4] == "following":
                    if not self._authed():
                        return self._send(401, {"title": "Unauthorized", "status": 401, "detail": "Unauthorized"})
                    if mock.delete_script:
                        st, body, hdrs = mock.delete_script.pop(0)
                        return self._send(st, body, hdrs)
                    return self._send(200, {"data": {"following": False}},
                                      {"x-rate-limit-limit": 50, "x-rate-limit-remaining": 49})
                self._send(404, {"title": "Not Found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(n)
                self._record(body)
                if self.path != "/2/oauth2/token":
                    return self._send(404, {"title": "Not Found"})
                if mock.token_script:
                    st, b = mock.token_script.pop(0)
                    return self._send(st, b)
                f = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
                auth = self.headers.get("Authorization")
                if auth:
                    if auth != "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode():
                        return self._send(401, {"error": "unauthorized_client"})
                elif f.get("client_id") != CLIENT_ID:
                    return self._send(400, {"error": "invalid_request", "error_description": "Missing client_id"})
                if f.get("grant_type") == "authorization_code":
                    c = mock.codes.pop(f.get("code"), None)
                    if not c:
                        return self._send(400, {"error": "invalid_grant", "error_description": "bad code"})
                    challenge, redirect = c
                    calc = base64.urlsafe_b64encode(hashlib.sha256(f["code_verifier"].encode()).digest()
                                                    ).rstrip(b"=").decode()
                    if calc != challenge or f.get("redirect_uri") != redirect:
                        return self._send(400, {"error": "invalid_grant", "error_description": "pkce/redirect"})
                    mock.valid_tokens = {ACCESS1}
                    return self._send(200, {"token_type": "bearer", "expires_in": 7200, "access_token": ACCESS1,
                                            "refresh_token": REFRESH1,
                                            "scope": "tweet.read users.read follows.write offline.access"})
                if f.get("grant_type") == "refresh_token":
                    if f.get("refresh_token") != REFRESH1:
                        return self._send(400, {"error": "invalid_grant"})
                    mock.valid_tokens = {ACCESS2}
                    return self._send(200, {"token_type": "bearer", "expires_in": 7200, "access_token": ACCESS2,
                                            "refresh_token": REFRESH2,
                                            "scope": "tweet.read users.read follows.write offline.access"})
                self._send(400, {"error": "unsupported_grant_type"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def deletes(self):
        return [r for r in self.requests if r["method"] == "DELETE"]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def write_csv(path, rows):
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=HEADER)
        w.writeheader()
        for r in rows:
            w.writerow({**{k: "" for k in HEADER}, **r})


def row(uid, handle, disp="unfollow", status=""):
    return {"cleanup_status": status, "user_id": "'" + uid, "handle": "'@" + handle, "name": handle.title(),
            "profile_url": f"https://x.com/{handle}", "disposition": disp, "category": "Test reason " + handle}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)
        self.mock = MockX()
        self.port = free_port()
        self.redirect = f"http://127.0.0.1:{self.port}/callback"
        self.slept = []
        self.inputs = []
        self.saved = (xu.SLEEP, xu.INPUT, xu.OPEN_BROWSER, xu.http_request, xu.GETPASS)
        xu.SLEEP = lambda s: self.slept.append(s)
        xu.INPUT = self._input
        xu.GETPASS = self._getpass
        xu.OPEN_BROWSER = self._browser
        self.browser_state_override = None
        real_http = self.saved[3]
        allowed = (self.mock.base,)

        self.http_timeouts = []

        def guarded(method, url, *a, **k):  # hard guarantee: never reach the real X API
            if not url.startswith(allowed):
                raise AssertionError("test tried to reach a non-mock URL: " + url)
            self.http_timeouts.append(k.get("timeout"))
            return real_http(method, url, *a, **k)
        xu.http_request = guarded
        xu._SECRETS.clear()

    def tearDown(self):
        xu.SLEEP, xu.INPUT, xu.OPEN_BROWSER, xu.http_request, xu.GETPASS = self.saved
        self.mock.close()
        self.tmp.cleanup()

    def _input(self, prompt=""):
        self.prompts = getattr(self, "prompts", []) + [prompt]
        if not self.inputs:
            raise AssertionError("unexpected prompt: " + prompt)
        return self.inputs.pop(0)

    def _getpass(self, prompt=""):
        """Feed the next scripted answer to a secret prompt (not echoed)."""
        self.secret_prompts = getattr(self, "secret_prompts", []) + [prompt]
        return self._input(prompt)

    def _browser(self, url):
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
        self.auth_query = q
        code = "AUTHCODE_" + os.urandom(6).hex()
        self.mock.codes[code] = (q["code_challenge"], q["redirect_uri"])
        state = self.browser_state_override or q["state"]
        cb = q["redirect_uri"] + "?" + urllib.parse.urlencode({"state": state, "code": code})

        def hit():
            time.sleep(0.2)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            opener.open(cb, timeout=10).read()
        threading.Thread(target=hit, daemon=True).start()
        return True

    def cli(self, *args):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            code = xu.main(["--data-dir", str(self.data_dir), *args])
        self.last_out = o.getvalue() + e.getvalue()
        self.all_out = getattr(self, "all_out", "") + self.last_out
        return code

    def config(self, secret="", protected=None, **over):
        """Write config.toml from the shipped template (protected=None keeps the template's list, empty by default)."""
        values = dict(client_id=CLIENT_ID, client_secret=secret, redirect_uri=self.redirect,
                      expected_username=ME["username"], expected_user_id=ME["id"],
                      api_base=self.mock.base, authorize_url="http://127.0.0.1:9/i/oauth2/authorize")
        values.update(over)
        text = xu.render_config((TOOL / "config.example.toml").read_text(), values, protected)
        xu.write_text_atomic(self.data_dir / "config.toml", text, 0o600)
        return values

    def tokens(self, access=ACCESS1, refresh=REFRESH1, expires_in=7200):
        xu.write_json_atomic(self.data_dir / "tokens.json", {"access_token": access, "refresh_token": refresh,
                                                          "expires_at": time.time() + expires_in, "scope": "x"}, 0o600)

    def small_queue(self, n=5, extra_rows=()):
        rows = [row(str(1000 + i), f"acct{i}") for i in range(n)] + list(extra_rows)
        src = self.data_dir / "src.csv"
        write_csv(src, rows)
        self.assertEqual(self.cli("build", "--source", str(src)), 0, self.last_out)
        return json.loads((self.data_dir / "queue.json").read_text())

    def results(self):
        p = self.data_dir / "results.csv"
        if not p.exists():
            return []
        with open(p, encoding="utf-8") as fh:
            return list(csv.DictReader(fh))

    def passed_first_test(self):
        with open(self.data_dir / "results.csv", "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(xu.RESULTS_HEADER)
            w.writerow(["2000-01-01 00:00:00 UTC", "999", "old", "unfollowed", "200", ""])


class TestPKCEAndAuth(Base):
    def test_pkce_s256_rfc7636_vector(self):
        self.assertEqual(xu.code_challenge_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        v = xu.make_code_verifier()
        self.assertTrue(43 <= len(v) <= 128)
        self.assertRegex(v, r"^[A-Za-z0-9\-._~]+$")
        self.assertNotEqual(v, xu.make_code_verifier())

    def test_authorize_url(self):
        cfg = dict(xu.DEFAULT_CONFIG, client_id=CLIENT_ID)
        url = xu.build_authorize_url(cfg, "st8", "chal")
        self.assertTrue(url.startswith("https://x.com/i/oauth2/authorize?"))
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertEqual(q["response_type"], ["code"])
        self.assertEqual(q["code_challenge_method"], ["S256"])
        self.assertEqual(q["redirect_uri"], ["http://127.0.0.1:8765/callback"])
        self.assertEqual(q["scope"], ["tweet.read users.read follows.write offline.access"])
        self.assertIn("scope=tweet.read%20users.read%20follows.write%20offline.access", url)

    def test_state_mismatch_parse(self):
        with self.assertRaises(xu.Stop):
            xu.parse_callback("http://127.0.0.1:8765/callback?state=evil&code=abc", "good")
        with self.assertRaises(xu.Stop):
            xu.parse_callback("http://127.0.0.1:8765/callback?code=abc", "good")
        with self.assertRaises(xu.Stop):
            xu.parse_callback("http://127.0.0.1:8765/callback?error=access_denied&state=good", "good")
        self.assertEqual(xu.parse_callback("http://127.0.0.1:8765/callback?state=good&code=abc", "good"), "abc")

    def test_state_mismatch_full_flow_saves_nothing(self):
        self.config()
        self.browser_state_override = "attacker-state"
        self.assertEqual(self.cli("auth", "--timeout", "10"), 2)
        self.assertIn("state mismatch", self.last_out)
        self.assertFalse((self.data_dir / "tokens.json").exists())
        self.assertFalse([r for r in self.mock.requests if r["method"] == "POST"])

    def test_auth_public_client(self):
        self.config(secret="")
        self.assertEqual(self.cli("auth", "--timeout", "10"), 0, self.last_out)
        post = [r for r in self.mock.requests if r["method"] == "POST"][0]
        form = urllib.parse.parse_qs(post["body"])
        self.assertEqual(form["client_id"], [CLIENT_ID])
        self.assertEqual(form["grant_type"], ["authorization_code"])
        self.assertEqual(form["redirect_uri"], [self.redirect])
        self.assertNotIn("authorization", post["headers"])
        self.assertEqual(post["headers"]["content-type"], "application/x-www-form-urlencoded")
        tok = json.loads((self.data_dir / "tokens.json").read_text())
        self.assertEqual(tok["access_token"], ACCESS1)
        self.assertEqual(tok["refresh_token"], REFRESH1)
        self.assertEqual(stat.S_IMODE(os.stat(self.data_dir / "tokens.json").st_mode), 0o600)
        self.assertEqual(self.auth_query["code_challenge_method"], "S256")
        self.assertNotIn(ACCESS1, self.last_out)
        self.assertNotIn(REFRESH1, self.last_out)
        self.assertNotIn("could not be verified", self.last_out)
        self.assertNotIn("follows.write was not granted", self.last_out)

    def test_auth_warns_when_scope_is_missing(self):
        """If X omits or leaves scope empty, warn that follows.write could not be verified and continue."""
        self.config(secret="")
        for body in (
            {"token_type": "bearer", "expires_in": 7200, "access_token": ACCESS1, "refresh_token": REFRESH1},
            {"token_type": "bearer", "expires_in": 7200, "access_token": ACCESS1, "refresh_token": REFRESH1,
             "scope": ""},
            {"token_type": "bearer", "expires_in": 7200, "access_token": ACCESS1, "refresh_token": REFRESH1,
             "scope": "   "},
        ):
            (self.data_dir / "tokens.json").unlink(missing_ok=True)
            self.mock.token_script = [(200, body)]
            self.assertEqual(self.cli("auth", "--timeout", "10"), 0, self.last_out)
            self.assertIn("could not be verified", self.last_out)
            self.assertIn("403", self.last_out)
            self.assertNotIn("follows.write was not granted", self.last_out)
            self.assertTrue((self.data_dir / "tokens.json").exists())

    def test_auth_warns_when_follows_write_is_absent(self):
        """A reported scope list that lacks follows.write still produces the existing warning."""
        self.config(secret="")
        self.mock.token_script = [(200, {"token_type": "bearer", "expires_in": 7200,
                                         "access_token": ACCESS1, "refresh_token": REFRESH1,
                                         "scope": "tweet.read users.read offline.access"})]
        self.assertEqual(self.cli("auth", "--timeout", "10"), 0, self.last_out)
        self.assertIn("follows.write was not granted", self.last_out)
        self.assertNotIn("could not be verified", self.last_out)
        self.assertTrue((self.data_dir / "tokens.json").exists())

    def test_auth_confidential_client(self):
        self.config(secret=CLIENT_SECRET)
        self.assertEqual(self.cli("auth", "--timeout", "10"), 0, self.last_out)
        post = [r for r in self.mock.requests if r["method"] == "POST"][0]
        self.assertEqual(post["headers"]["authorization"],
                         "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode())
        self.assertNotIn("client_id", urllib.parse.parse_qs(post["body"]))
        self.assertTrue((self.data_dir / "tokens.json").exists())
        self.assertNotIn(CLIENT_SECRET, self.last_out)

    def test_auth_manual_paste_fallback(self):
        self.config()
        captured = {}

        def browser_noop(url):
            q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
            captured.update(q)
            return True
        xu.OPEN_BROWSER = browser_noop
        # --manual: no server; the tool prints the URL and asks for the pasted redirect
        out = io.StringIO()
        orig_input = xu.INPUT

        def paste(prompt=""):
            url_line = [l for l in self.cli_buffer.getvalue().splitlines() if "oauth2/authorize?" in l][0].strip()
            q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url_line).query).items()}
            self.mock.codes["MANUALCODE1"] = (q["code_challenge"], q["redirect_uri"])
            return f"{self.redirect}?state={q['state']}&code=MANUALCODE1"
        xu.INPUT = paste
        self.cli_buffer = out
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = xu.main(["--data-dir", str(self.data_dir), "auth", "--manual"])
        xu.INPUT = orig_input
        self.assertEqual(code, 0, out.getvalue())
        self.assertTrue((self.data_dir / "tokens.json").exists())

    def test_token_exchange_error_is_explained_without_secrets(self):
        self.config(secret=CLIENT_SECRET)
        self.mock.token_script.append((401, {"error": "unauthorized_client",
                                             "error_description": "Missing valid authorization header"}))
        self.assertEqual(self.cli("auth", "--timeout", "10"), 2)
        self.assertIn("unauthorized_client", self.last_out)
        self.assertNotIn(CLIENT_SECRET, self.last_out)
        self.assertFalse((self.data_dir / "tokens.json").exists())


class TestIdentityAndRefresh(Base):
    def test_whoami_ok(self):
        self.config()
        self.tokens()
        self.assertEqual(self.cli("whoami"), 0, self.last_out)
        self.assertIn("@test_owner", self.last_out)
        self.assertIn("OK", self.last_out)

    def test_refresh_on_401(self):
        self.config()
        self.tokens(access="EXPIRED_ACCESS_xxxxxx")
        self.assertEqual(self.cli("whoami"), 0, self.last_out)
        posts = [r for r in self.mock.requests if r["method"] == "POST"]
        self.assertEqual(len(posts), 1)
        f = urllib.parse.parse_qs(posts[0]["body"])
        self.assertEqual(f["grant_type"], ["refresh_token"])
        self.assertEqual(f["refresh_token"], [REFRESH1])
        tok = json.loads((self.data_dir / "tokens.json").read_text())
        self.assertEqual((tok["access_token"], tok["refresh_token"]), (ACCESS2, REFRESH2))  # rotation saved
        self.assertEqual(stat.S_IMODE(os.stat(self.data_dir / "tokens.json").st_mode), 0o600)

    def test_proactive_refresh_when_expired(self):
        self.config()
        self.tokens(expires_in=-10)
        self.assertEqual(self.cli("whoami"), 0, self.last_out)
        self.assertEqual(self.mock.requests[0]["method"], "POST")

    def test_401_after_refresh_stops(self):
        self.config()
        self.tokens()
        self.mock.me_script = [(401, {"title": "Unauthorized"}), (401, {"title": "Unauthorized"})]
        self.assertEqual(self.cli("whoami"), 2)
        self.assertIn("401", self.last_out)
        self.assertIn("auth", self.last_out)
        self.assertIn("--data-dir", self.last_out)
        self.assertIn(str(self.data_dir), self.last_out)
        self.assertIn(str(self.data_dir / "config.toml"), self.last_out)
        self.assertEqual(len([r for r in self.mock.requests if r["method"] == "POST"]), 1)

    def test_identity_mismatch_aborts_before_any_write(self):
        self.config()
        self.tokens()
        self.small_queue(3)
        self.passed_first_test()
        self.mock.me = {"id": "123", "username": "someone_else", "name": "X"}
        self.inputs = ["UNFOLLOW 3"]
        self.assertEqual(self.cli("run", "--execute"), 2)
        self.assertIn("IDENTITY MISMATCH", self.last_out)
        self.assertEqual(self.mock.deletes(), [])
        self.assertEqual(self.inputs, ["UNFOLLOW 3"])  # never even asked
        self.assertEqual(self.cli("whoami"), 3)

    def test_identity_mismatch_by_id_only(self):
        self.config()
        self.tokens()
        self.mock.me = {"id": "999", "username": ME["username"], "name": "X"}
        self.assertEqual(self.cli("whoami"), 3)


class TestQueue(Base):
    def test_protected_excluded_by_id_and_handle(self):
        self.config(protected=[FRIEND])
        rows = [row(FRIEND["user_id"], FRIEND["username"]), row("555", "Protected_Demo"),
                row(FRIEND["user_id"], "renamed"), row("777", "ok")]
        q = self.small_queue(0, rows)
        ids = [i["user_id"] for i in q["items"]]
        self.assertEqual(ids, ["777"])
        self.assertIn("3 protected", self.last_out)
        self.cli("build", "--source", str(self.data_dir / "src.csv"), "--extra-ids", FRIEND["user_id"] + ",888")
        q = json.loads((self.data_dir / "queue.json").read_text())
        self.assertEqual([i["user_id"] for i in q["items"]], ["777", "888"])

    def test_tampered_queue_with_protected_account_refused(self):
        self.config(protected=[FRIEND])
        q = self.small_queue(2)
        q["items"].append({"user_id": FRIEND["user_id"], "username": FRIEND["username"],
                           "name": "", "reason": "", "origin": "x"})
        q["count"] = 3
        q["sha256"] = xu.canonical_sha(q["items"])
        (self.data_dir / "queue.json").write_text(json.dumps(q))
        self.assertEqual(self.cli("preview"), 2)
        self.assertIn("protected account @protected_demo", self.last_out)

    def test_tampered_queue_sha_mismatch(self):
        q = self.small_queue(2)
        q["items"][0]["user_id"] = "31337"
        (self.data_dir / "queue.json").write_text(json.dumps(q))
        self.assertEqual(self.cli("preview"), 2)
        self.assertIn("SHA256 mismatch", self.last_out)

    def test_checked_and_non_unfollow_excluded(self):
        rows = [row("1", "a"), row("2", "b", status="checked"), row("3", "c", disp="prune_optional"),
                row("4", "d", disp="reserve"), row("5", "e", disp="review"), row("1", "a")]
        q = self.small_queue(0, rows)
        self.assertEqual([i["user_id"] for i in q["items"]], ["1"])

    def test_extra_csv_explicit_only(self):
        extra = self.data_dir / "extra.csv"
        write_csv(extra, [row("61", "opt1", disp="prune_optional"), row("62", "opt2", disp="prune_optional")])
        q = self.small_queue(1)
        self.assertEqual(q["count"], 1)
        self.cli("build", "--source", str(self.data_dir / "src.csv"), "--extra-csv", str(extra))
        q = json.loads((self.data_dir / "queue.json").read_text())
        self.assertEqual([i["user_id"] for i in q["items"]], ["1000", "61", "62"])

    @unittest.skipUnless(UNFOLLOW_CSV.exists(), "needs your private data/unfollow.csv")
    def test_real_unfollow_list_build(self):
        self.assertEqual(self.cli("build", "--source", str(UNFOLLOW_CSV)), 0, self.last_out)
        q = json.loads((self.data_dir / "queue.json").read_text())
        self.assertEqual(q["count"], 276)
        ids = [i["user_id"] for i in q["items"]]
        self.assertEqual(len(set(ids)), 276)
        self.assertTrue(all(i.isdigit() for i in ids))
        self.assertTrue(all(i["origin"] == "unfollow-list" for i in q["items"]))
        sha1 = q["sha256"]
        self.cli("build", "--source", str(UNFOLLOW_CSV))
        self.assertEqual(json.loads((self.data_dir / "queue.json").read_text())["sha256"], sha1)  # deterministic
        self.assertIn("QUEUE COUNT: 276", self.last_out)
        # every queued row is disposition=unfollow and not checked in the bundled CSV
        src = {xu.clean_cell(r["user_id"]): r for r in xu.read_csv_rows(UNFOLLOW_CSV)}
        for i in ids:
            self.assertEqual(src[i]["disposition"], "unfollow")
            self.assertNotEqual(src[i]["cleanup_status"], "checked")


class TestRun(Base):
    def setUp(self):
        super().setUp()
        self.config()
        self.tokens()

    def test_dry_run_makes_zero_requests(self):
        self.small_queue(5)
        (self.data_dir / "tokens.json").unlink()  # dry run must not even need tokens
        self.assertEqual(self.cli("run"), 0, self.last_out)
        self.assertIn("DRY RUN", self.last_out)
        self.assertEqual(self.mock.requests, [])
        self.assertEqual(self.slept, [])
        self.assertFalse((self.data_dir / "results.csv").exists())
        self.assertEqual(self.cli("run", "--first-test"), 0)
        self.assertEqual(self.mock.requests, [])

    def test_max_zero_selects_nothing(self):
        """--max 0 is a valid cap: run selects no accounts and exits successfully."""
        self.small_queue(5)
        self.assertEqual(self.cli("run", "--max", "0"), 0, self.last_out)
        self.assertIn("the per-run unfollow cap is 0", self.last_out)
        self.assertEqual(self.mock.requests, [])

    def test_negative_and_noninteger_cli_numbers_are_rejected(self):
        """CLI numeric options accept only integers of 0 or more."""
        self.small_queue(5)
        for args, needle in [
            (("run", "--max", "-5"), "--max"),
            (("run", "--max", "1.5"), "--max"),
            (("preview", "--limit", "-1"), "--limit"),
            (("preview", "--limit", "2.5"), "--limit"),
            (("auth", "--timeout", "-1"), "--timeout"),
            (("auth", "--timeout", "1.5"), "--timeout"),
        ]:
            self.assertEqual(self.cli(*args), 2, (args, self.last_out))
            self.assertIn(needle, self.last_out)
            self.assertIn("integer of 0 or more", self.last_out)
        self.assertEqual(self.mock.requests, [])

    def test_preview_limit_zero_shows_only_the_summary(self):
        """preview --limit 0 prints the queue summary and no account rows."""
        self.small_queue(5)
        self.assertEqual(self.cli("preview", "--limit", "0"), 0, self.last_out)
        self.assertIn("Queue SHA256", self.last_out)
        self.assertNotIn("   1.", self.last_out)
        self.assertIn("more", self.last_out)

    def test_confirmation_required(self):
        self.small_queue(3)
        for typed in ["", "yes", "y", "UNFOLLOW", "UNFOLLOW 2", "unfollow 1", "UNFOLLOW 1 now"]:
            self.inputs = [typed]
            self.assertEqual(self.cli("run", "--first-test", "--execute"), 1)
        self.assertEqual(self.mock.deletes(), [])
        self.assertIn("UNFOLLOW 1", self.prompts[0])

    def test_bulk_requires_first_test(self):
        self.small_queue(3)
        self.assertEqual(self.cli("run", "--execute"), 2)
        self.assertIn("--first-test", self.last_out)
        self.assertEqual(self.mock.requests, [])

    def test_run_cap_and_daily_unfollow_cap(self):
        self.small_queue(60)
        self.passed_first_test()
        self.inputs = ["UNFOLLOW 25"]
        self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        self.assertEqual(len(self.mock.deletes()), 25)
        self.assertEqual(len(self.slept), 24)
        self.assertTrue(all(20 <= s <= 40 for s in self.slept))
        # daily unfollow cap 40: only 15 left today
        self.inputs = ["UNFOLLOW 15"]
        self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        self.assertEqual(len(self.mock.deletes()), 40)
        self.assertEqual(self.cli("run", "--execute"), 0)
        self.assertIn("daily unfollow cap reached", self.last_out)
        self.assertEqual(len(self.mock.deletes()), 40)
        self.cli("status")
        self.assertIn("40 of 40", self.last_out)
        self.assertIn("Remaining: 20", self.last_out)

    def test_custom_max_and_delay_floor(self):
        self.config(delay_min_seconds=1, delay_max_seconds=2)
        self.small_queue(5)
        self.passed_first_test()
        self.inputs = ["UNFOLLOW 3"]
        self.assertEqual(self.cli("run", "--execute", "--max", "3"), 0)
        self.assertEqual(len(self.mock.deletes()), 3)
        self.assertTrue(all(s >= xu.MIN_DELAY_FLOOR for s in self.slept))

    def test_429_stops_and_reports_reset(self):
        self.small_queue(3)
        self.passed_first_test()
        reset = int(time.time()) + 900
        self.mock.delete_script = [(200, {"data": {"following": False}}, {}),
                                   (429, {"title": "Too Many Requests", "detail": "Too Many Requests"},
                                    {"x-rate-limit-reset": reset})]
        self.inputs = ["UNFOLLOW 3"]
        self.assertEqual(self.cli("run", "--execute"), 2)
        self.assertIn("429", self.last_out)
        self.assertIn(time.strftime("%Y-%m-%d %H:%M", time.localtime(reset)), self.last_out)
        self.assertNotIn("--wait", self.last_out)
        self.assertEqual(len(self.mock.deletes()), 2)
        st = [r["status"] for r in self.results()]
        self.assertEqual(st[-2:], ["unfollowed", "rate_limited"])
        self.cli("status")
        self.assertIn("Remaining: 2", self.last_out)

    def test_429_on_first_request_stops(self):
        self.small_queue(2)
        self.passed_first_test()
        self.mock.delete_script = [(429, {"title": "Too Many Requests"}, {"x-rate-limit-reset": int(time.time()) + 60})]
        self.inputs = ["UNFOLLOW 2"]
        self.assertEqual(self.cli("run", "--execute"), 2)
        self.assertEqual(len(self.mock.deletes()), 1)

    def test_403_message(self):
        self.small_queue(3)
        self.mock.delete_script = [(403, {"title": "Forbidden", "type": "about:blank", "status": 403,
                                          "detail": "You are not permitted to perform this action."}, {})]
        self.inputs = ["UNFOLLOW 1"]
        self.assertEqual(self.cli("run", "--first-test", "--execute"), 2)
        for s in ["403", "Read and write", "credits", "self-serve", "You are not permitted to perform this action."]:
            self.assertIn(s, self.last_out)
        self.assertEqual(len(self.mock.deletes()), 1)
        self.assertEqual(self.results()[-1]["status"], "error_403")
        self.assertNotIn(ACCESS1, self.last_out)

    def test_403_on_identity(self):
        self.small_queue(1)
        self.mock.me_script = [(403, {"title": "Client Forbidden", "reason": "client-not-enrolled",
                                      "detail": "When authenticating requests to the X API v2 endpoints, you must use "
                                                "keys and tokens from an X developer App that is attached to a Project."})]
        self.inputs = ["UNFOLLOW 1"]
        self.assertEqual(self.cli("run", "--first-test", "--execute"), 2)
        self.assertIn("client-not-enrolled", self.last_out)
        self.assertEqual(self.mock.deletes(), [])

    def test_404_logged_as_skipped(self):
        self.small_queue(2)
        self.passed_first_test()
        self.mock.delete_script = [(404, {"title": "Not Found Error", "type": "https://api.x.com/2/problems/resource-not-found",
                                          "detail": "Could not find user"}, {}),
                                   (200, {"errors": [{"title": "Not Found Error", "type":
                                          "https://api.x.com/2/problems/resource-not-found"}]}, {})]
        self.inputs = ["UNFOLLOW 2"]
        self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        self.assertEqual([r["status"] for r in self.results()][-2:], ["skipped_not_found", "skipped_not_found"])
        self.cli("status")
        self.assertIn("Remaining: 0", self.last_out)

    def test_unexpected_answers_stop(self):
        self.small_queue(3)
        self.passed_first_test()
        self.mock.delete_script = [(200, {"data": {"following": True}}, {})]
        self.inputs = ["UNFOLLOW 3"]
        self.assertEqual(self.cli("run", "--execute"), 2)
        self.assertEqual(len(self.mock.deletes()), 1)
        self.mock.delete_script = [(503, {"title": "Service Unavailable"}, {})]
        self.inputs = ["UNFOLLOW 3"]
        self.assertEqual(self.cli("run", "--execute"), 2)
        self.assertEqual(len(self.mock.deletes()), 2)
        self.assertIn("Unexpected", self.last_out)

    def test_401_refresh_during_run(self):
        self.small_queue(2)
        self.passed_first_test()
        self.inputs = ["UNFOLLOW 2"]
        xu_valid = self.mock

        orig = xu.XClient.unfollow
        calls = {"n": 0}

        def expire_after_first(client, s, t):
            calls["n"] += 1
            if calls["n"] == 2:
                xu_valid.valid_tokens = set()  # access token revoked -> 401 -> refresh issues ACCESS2
            return orig(client, s, t)
        xu.XClient.unfollow = expire_after_first
        try:
            self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        finally:
            xu.XClient.unfollow = orig
        self.assertEqual(len([r for r in self.results() if r["status"] == "unfollowed"]), 3)
        self.assertEqual(json.loads((self.data_dir / "tokens.json").read_text())["access_token"], ACCESS2)

    def test_resume_and_ctrl_c(self):
        self.small_queue(5)
        self.passed_first_test()

        def interrupt(_s):
            raise KeyboardInterrupt
        xu.SLEEP = interrupt
        self.inputs = ["UNFOLLOW 5"]
        self.assertEqual(self.cli("run", "--execute"), 130)
        self.assertIn("Progress is saved", self.last_out)
        self.assertEqual(len(self.mock.deletes()), 1)
        prog = json.loads((self.data_dir / "progress.json").read_text())
        self.assertIn("1000", prog["done"])
        xu.SLEEP = lambda s: None
        self.inputs = ["UNFOLLOW 4"]
        self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        paths = [r["path"] for r in self.mock.deletes()]
        self.assertEqual(paths.count(f"/2/users/{ME['id']}/following/1000"), 1)  # not repeated
        self.assertEqual(len(paths), 5)
        # results.csv alone (progress.json deleted) is enough to resume
        (self.data_dir / "progress.json").unlink()
        self.cli("status")
        self.assertIn("Remaining: 0", self.last_out)

    @unittest.skipUnless(UNFOLLOW_CSV.exists(), "needs your private data/unfollow.csv")
    def test_e2e_first_test_against_mock(self):
        """init -> auth -> whoami -> build -> preview -> run --first-test --execute -> run --execute."""
        (self.data_dir / "config.toml").unlink()
        (self.data_dir / "tokens.json").unlink()
        self.assertEqual(self.cli("init", "--client-id", CLIENT_ID, "--public", "--redirect-uri", self.redirect,
                                  "--expected-username", "@" + ME["username"], "--expected-user-id", ME["id"],
                                  "--use-defaults"), 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.data_dir / "config.toml").st_mode), 0o600)
        self.assertEqual(self.cli("init", "--client-id", "x", "--public", "--expected-username", "x", "--use-defaults"), 2)
        raw = tomllib.loads((self.data_dir / "config.toml").read_text())
        self.assertEqual((raw["account"]["expected_username"], raw["account"]["expected_user_id"]),
                         (ME["username"], ME["id"]))
        self.assertEqual(raw["app"]["client_id"], CLIENT_ID)
        text = (self.data_dir / "config.toml").read_text().replace('"https://api.x.com"', f'"{self.mock.base}"')
        text = text.replace('"https://x.com/i/oauth2/authorize"', '"http://127.0.0.1:9/i/oauth2/authorize"')
        (self.data_dir / "config.toml").write_text(text)
        self.assertEqual(self.cli("auth", "--timeout", "10"), 0, self.last_out)
        self.assertEqual(self.cli("whoami"), 0, self.last_out)
        self.assertEqual(self.cli("build", "--source", str(UNFOLLOW_CSV)), 0, self.last_out)
        q = json.loads((self.data_dir / "queue.json").read_text())
        self.assertEqual(self.cli("preview"), 0)
        first = q["items"][0]
        self.assertIn(first["user_id"], self.last_out)
        n_before = len(self.mock.requests)
        self.inputs = ["UNFOLLOW 1"]
        self.assertEqual(self.cli("run", "--first-test", "--execute"), 0, self.last_out)
        new = self.mock.requests[n_before:]
        self.assertEqual([r["method"] for r in new], ["GET", "DELETE"])  # identity check, then exactly one write
        self.assertEqual(new[0]["path"], "/2/users/me")
        self.assertEqual(new[1]["path"], f"/2/users/{ME['id']}/following/{first['user_id']}")
        self.assertEqual(new[1]["headers"]["authorization"], "Bearer " + ACCESS1)
        self.assertIn("First test passed", self.last_out)
        res = self.results()
        self.assertEqual(len(res), 1)
        self.assertEqual((res[0]["user_id"], res[0]["status"], res[0]["http"]), (first["user_id"], "unfollowed", "200"))
        self.inputs = ["UNFOLLOW 25"]
        self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        self.assertEqual(len(self.mock.deletes()), 26)
        self.cli("status")
        self.assertIn("Done: 26", self.last_out)
        self.assertIn("Remaining: 250", self.last_out)
        # no secrets anywhere in output or state files except tokens.json
        for secret in (ACCESS1, REFRESH1, ACCESS2, REFRESH2):
            self.assertNotIn(secret, self.all_out)
            for f in ("results.csv", "progress.json", "queue.json"):
                self.assertNotIn(secret, (self.data_dir / f).read_text())
        self.assertEqual(stat.S_IMODE(os.stat(self.data_dir / "tokens.json").st_mode), 0o600)


class TestProtected(Base):
    PROTECTED = [{"username": "alice"}, {"user_id": "2002"}, {"username": "Bob", "user_id": "3003", "note": "friend"}]

    def test_multiple_protected_accounts_excluded_from_build(self):
        self.config(protected=self.PROTECTED)
        rows = [row("2001", "alice"), row("2005", "ALICE"), row("2002", "renamed"), row("3003", "x"),
                row("3009", "bob"), row("888888", "unrelated"), row("777", "ok")]
        q = self.small_queue(0, rows)
        # unrelated is not in this custom list, so it is NOT protected here
        self.assertEqual([i["user_id"] for i in q["items"]], ["888888", "777"])
        self.assertIn("5 protected", self.last_out)
        self.cli("build", "--source", str(self.data_dir / "src.csv"), "--extra-ids", "2002,3003,888")
        q = json.loads((self.data_dir / "queue.json").read_text())
        self.assertEqual([i["user_id"] for i in q["items"]], ["888888", "777", "888"])

    def test_tampered_queue_with_any_protected_account_refused(self):
        self.config(protected=self.PROTECTED)
        q = self.small_queue(2)
        q["items"].append({"user_id": "2002", "username": "someone", "name": "", "reason": "", "origin": "x"})
        q["count"] = 3
        q["sha256"] = xu.canonical_sha(q["items"])
        (self.data_dir / "queue.json").write_text(json.dumps(q))
        self.assertEqual(self.cli("preview"), 2)
        self.assertIn("protected account @someone (id 2002)", self.last_out)
        self.assertEqual(self.cli("run"), 2)

    def test_account_protected_after_build_blocks_run(self):
        self.config()
        self.tokens()
        self.small_queue(3)
        self.passed_first_test()
        self.config(protected=[FRIEND, {"username": "acct1"}])  # protected later, e.g. user changed their mind
        self.inputs = ["UNFOLLOW 3"]
        self.assertEqual(self.cli("run", "--execute"), 2)
        self.assertIn("@acct1", self.last_out)
        self.assertEqual(self.mock.requests, [])

    def test_is_protected_and_remaining_items(self):
        cfg = xu.config_from_data({"protected_accounts": self.PROTECTED}, "t")
        self.assertTrue(xu.is_protected(cfg, "1", "@Alice"))
        self.assertTrue(xu.is_protected(cfg, "2002", ""))
        self.assertTrue(xu.is_protected(cfg, "9", "BOB"))
        self.assertFalse(xu.is_protected(cfg, "2003", "alicia"))
        self.assertFalse(xu.is_protected(cfg, "", ""))
        q = {"items": [{"user_id": "2002", "username": "z"}, {"user_id": "5", "username": "e"}]}
        self.assertEqual(xu.remaining_items(q, {"done": {}}, cfg), [q["items"][1]])

    def test_run_time_check_refuses_protected(self):
        self.config(protected=[FRIEND])
        self.tokens()
        self.small_queue(2)
        self.passed_first_test()
        orig = xu.load_queue

        def sneaky(paths, cfg):  # simulate a queue that slipped past load_queue's check
            q = orig(paths, cfg)
            q["items"].insert(0, {"user_id": FRIEND["user_id"], "username": FRIEND["username"],
                                  "name": "", "reason": "", "origin": "x"})
            return q
        orig_rem = xu.remaining_items
        xu.load_queue = sneaky
        xu.remaining_items = lambda q, prog, cfg: [it for it in q["items"] if it["user_id"] not in prog["done"]]
        try:
            self.inputs = ["UNFOLLOW 3"]
            self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        finally:
            xu.load_queue, xu.remaining_items = orig, orig_rem
        self.assertNotIn("/following/" + FRIEND["user_id"], [r["path"] for r in self.mock.deletes()][0])
        self.assertEqual(len(self.mock.deletes()), 2)
        self.assertIn("refused_protected", [r["status"] for r in self.results()])

    def test_empty_protected_list_works(self):
        self.config(protected=[])
        q = self.small_queue(0, [row("888888", "unrelated"), row("777", "ok")])
        self.assertEqual([i["user_id"] for i in q["items"]], ["888888", "777"])
        self.assertNotIn("WARNING: no protected_accounts", self.last_out)
        self.cli("status")
        self.assertIn("Protected: none", self.last_out)
        self.assertNotIn("WARNING: no protected_accounts", self.last_out)

    def test_missing_protected_key_is_empty(self):
        self.config()
        self.cli("status")
        self.assertIn("Protected: none", self.last_out)
        self.assertNotIn("WARNING: no protected_accounts", self.last_out)

    def test_invalid_protected_entries_stop(self):
        for bad in ([{"note": "no id"}], [{"user_id": "abc"}], ["example"], [{"username": 5}]):
            with self.assertRaises(xu.Stop):
                xu.normalize_protected(bad, "t")
        self.assertEqual(xu.normalize_protected([{"user_id": 123456789}], "t")[0]["user_id"], "123456789")


class TestConfig(Base):
    def test_toml_sections_and_defaults(self):
        (self.data_dir / "config.toml").write_text('[app]\nclient_id = "abc"\n[limits]\ndaily_unfollow_cap = 7\n'
                                               '[account]\nexpected_user_id = 42\n')
        cfg = xu.load_config(xu.Paths(self.data_dir))
        self.assertEqual((cfg["client_id"], cfg["daily_unfollow_cap"], cfg["max_unfollow_per_run"]), ("abc", 7, 25))
        self.assertEqual(cfg["expected_user_id"], "42")  # number without quotes tolerated
        self.assertEqual(cfg["protected_accounts"], [])

    def test_example_matches_code_defaults(self):
        cfg = xu.read_config_toml(TOOL / "config.example.toml")
        for k, v in xu.DEFAULT_CONFIG.items():
            if k != "protected_accounts":
                self.assertEqual(cfg[k], v, k)
        self.assertEqual(cfg["protected_accounts"], [])
        for sec, keys in xu.CONFIG_SCHEMA.items():  # every setting is documented in the example
            raw = tomllib.loads((TOOL / "config.example.toml").read_text())
            if isinstance(keys, list):  # [[protected_accounts]] is commented out by default
                self.assertEqual(raw.get(sec, []), [])
            else:
                self.assertEqual(set(raw[sec]), set(keys))

    def test_unknown_key_warns(self):
        (self.data_dir / "config.toml").write_text('[limits]\ndelay_min_secondss = 7\n[[protected_accounts]]\nuser_id = "1"\n')
        self.assertEqual(self.cli("status"), 0)
        self.assertIn("unknown setting(s) ignored: limits.delay_min_secondss", self.last_out)

    def test_bad_type_and_syntax_stop(self):
        for text, msg in [('[limits]\ndaily_unfollow_cap = "40"\n', "integer"), ('[limits]\ndaily_unfollow_cap = -1\n', "0 or more"),
                          ('[app]\nclient_id = 5\n', "text"), ('[limits\n', "not valid TOML"),
                          ('[account]\nexpected_user_id = "abc"\n', "numeric")]:
            (self.data_dir / "config.toml").write_text(text)
            self.assertEqual(self.cli("status"), 2, text)
            self.assertIn(msg, self.last_out)

    def test_numeric_non_integers_and_booleans_are_rejected(self):
        """Config numeric settings must be unquoted integers of 0 or more."""
        for text in [
            '[limits]\ndaily_unfollow_cap = 7.4\n',
            '[limits]\ndelay_min_seconds = 11.6\n',
            '[timeouts]\nhttp_timeout_seconds = 30.0\n',
            '[limits]\nmax_unfollow_per_run = true\n',
            '[limits]\ndaily_unfollow_cap = "40"\n',
        ]:
            (self.data_dir / "config.toml").write_text(text)
            with self.assertRaises(xu.Stop) as ctx:
                xu.read_config_toml(self.data_dir / "config.toml")
            self.assertIn("integer of 0 or more", str(ctx.exception))

    def test_numeric_zero_is_accepted_in_config(self):
        """0 is a valid integer for limits and timeouts."""
        (self.data_dir / "config.toml").write_text(
            '[limits]\nmax_unfollow_per_run = 0\ndaily_unfollow_cap = 0\n'
            'delay_min_seconds = 0\ndelay_max_seconds = 0\n'
            '[timeouts]\nhttp_timeout_seconds = 0\nauth_callback_timeout_seconds = 0\n'
            'token_refresh_margin_seconds = 0\n')
        cfg = xu.read_config_toml(self.data_dir / "config.toml")
        self.assertEqual(cfg["max_unfollow_per_run"], 0)
        self.assertEqual(cfg["daily_unfollow_cap"], 0)
        self.assertEqual(cfg["http_timeout_seconds"], 0)
        self.assertEqual(self.cli("status"), 0, self.last_out)

    def test_limits_and_timeouts_from_config(self):
        self.config(daily_unfollow_cap=3, max_unfollow_per_run=2, delay_min_seconds=11, delay_max_seconds=12, http_timeout_seconds=7)
        self.tokens()
        self.small_queue(5)
        self.passed_first_test()
        self.inputs = ["UNFOLLOW 2"]
        self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        self.assertEqual(len(self.mock.deletes()), 2)
        self.assertTrue(all(11 <= s <= 12 for s in self.slept))
        self.assertEqual(set(self.http_timeouts), {7.0})
        self.inputs = ["UNFOLLOW 1"]
        self.assertEqual(self.cli("run", "--execute"), 0, self.last_out)
        self.assertEqual(len(self.mock.deletes()), 3)
        self.cli("status")
        self.assertIn("3 of 3", self.last_out)

    def test_source_csv_from_config(self):
        src = self.data_dir / "mine.csv"
        write_csv(src, [row("11", "a"), row("12", "b")])
        self.config(source_csv=str(src))
        self.assertEqual(self.cli("build"), 0, self.last_out)
        self.assertIn("QUEUE COUNT: 2", self.last_out)

    def test_init_writes_commented_toml(self):
        tricky = 'sec"ret\\with\\backslash'
        self.assertEqual(self.cli("init", "--client-id", "CID_1", "--client-secret", tricky,
                                  "--expected-username", "@New_Handle", "--use-defaults"), 0, self.last_out)
        path = self.data_dir / "config.toml"
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        text = path.read_text()
        self.assertIn("# Author: Spare Cycles Lab", text)
        self.assertIn("# Random pause between two unfollows", text)  # comments kept
        raw = tomllib.loads(text)
        self.assertEqual(raw["app"]["client_secret"], tricky)
        self.assertEqual(raw["account"]["expected_username"], "New_Handle")
        self.assertEqual(raw.get("protected_accounts", []), [])
        self.assertNotIn(tricky, self.last_out)
        self.assertEqual(getattr(self, "prompts", []), [])

    def test_init_requires_identity(self):
        self.assertEqual(self.cli("init", "--client-id", "CID", "--public", "--use-defaults"), 2)
        self.assertIn("--expected-username", self.last_out)
        self.assertFalse((self.data_dir / "config.toml").exists())
        self.assertEqual(self.cli("init", "--expected-username", "tester", "--public", "--use-defaults"), 2)
        self.assertIn("--client-id", self.last_out)
        self.assertFalse((self.data_dir / "config.toml").exists())
        self.assertEqual(self.cli("init", "--public", "--use-defaults"), 2)
        self.assertIn("--client-id", self.last_out)
        self.assertIn("--expected-username", self.last_out)

    def test_init_guided_session(self):
        """A full questionnaire with scripted answers writes the expected commented TOML."""
        self.inputs = [
            "FAKECLIENTID123",
            "public",
            "",
            "@SampleUser",
            "",
            "a_friend",
            "",
            "",
            "30",
            "Y",
        ]
        self.assertEqual(self.cli("init"), 0, self.last_out)
        self.assertTrue(self.prompts, "questionnaire should have prompted")
        self.assertEqual(getattr(self, "secret_prompts", []), [])
        path = self.data_dir / "config.toml"
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        text = path.read_text()
        self.assertIn("# Random pause between two unfollows", text)
        raw = tomllib.loads(text)
        self.assertEqual(raw["app"]["client_id"], "FAKECLIENTID123")
        self.assertEqual(raw["app"]["client_secret"], "")
        self.assertEqual(raw["app"]["redirect_uri"], "http://127.0.0.1:8765/callback")
        self.assertEqual(raw["account"]["expected_username"], "SampleUser")
        self.assertEqual(raw["account"]["expected_user_id"], "")
        self.assertEqual(raw["limits"]["max_unfollow_per_run"], 25)
        self.assertEqual(raw["limits"]["daily_unfollow_cap"], 30)
        self.assertEqual(raw["protected_accounts"], [{"username": "a_friend"}])
        self.assertIn("Summary", self.last_out)
        self.assertIn("FAKECLIENTID123", self.last_out)
        self.assertIn("./xunfollow.py", self.last_out)
        self.assertIn("--data-dir", self.last_out)
        self.assertIn(str(self.data_dir), self.last_out)
        self.assertIn(" auth", self.last_out)
        self.assertIn("whoami", self.last_out)
        self.assertIn("unfollow.csv", self.last_out)
        self.assertIn("first-test", self.last_out)
        self.assertEqual(self.inputs, [])

    def test_init_options_skip_prompts(self):
        """Passing an option skips that question; remaining ones are still asked."""
        self.inputs = [
            "",
            "",
            "",
            "",
            "y",
        ]
        self.assertEqual(self.cli("init", "--client-id", "CIDOPT", "--public",
                                  "--expected-username", "tester",
                                  "--redirect-uri", "http://127.0.0.1:9000/callback"), 0, self.last_out)
        joined = " | ".join(self.prompts)
        self.assertNotIn("Client ID", joined)
        self.assertNotIn("App type", joined)
        self.assertNotIn("Your X username", joined)
        self.assertNotIn("Redirect URI", joined)
        self.assertIn("user ID", joined)
        self.assertIn("protected", joined.lower())
        raw = tomllib.loads((self.data_dir / "config.toml").read_text())
        self.assertEqual(raw["app"]["client_id"], "CIDOPT")
        self.assertEqual(raw["app"]["redirect_uri"], "http://127.0.0.1:9000/callback")
        self.assertEqual(raw["account"]["expected_username"], "tester")
        self.assertEqual(raw.get("protected_accounts", []), [])
        self.assertEqual(self.inputs, [])

    def test_init_use_defaults_with_required_never_prompts(self):
        self.assertEqual(self.cli("init", "--client-id", "CIDYES", "--public",
                                  "--expected-username", "yesuser",
                                  "--protect", "friend1", "--protect", "@Friend2",
                                  "--max-unfollow-per-run", "15",
                                  "--daily-unfollow-cap", "20", "--use-defaults"), 0, self.last_out)
        self.assertEqual(getattr(self, "prompts", []), [])
        raw = tomllib.loads((self.data_dir / "config.toml").read_text())
        self.assertEqual(raw["app"]["client_id"], "CIDYES")
        self.assertEqual(raw["account"]["expected_username"], "yesuser")
        self.assertEqual(raw["limits"]["max_unfollow_per_run"], 15)
        self.assertEqual(raw["limits"]["daily_unfollow_cap"], 20)
        self.assertEqual([p["username"] for p in raw["protected_accounts"]], ["friend1", "Friend2"])

    def test_init_numeric_options_reject_invalid_values(self):
        """init --max-unfollow-per-run and --daily-unfollow-cap accept only integers of 0 or more."""
        base = ["init", "--client-id", "CID", "--public", "--expected-username", "tester", "--use-defaults"]
        for extra in (["--max-unfollow-per-run", "-1"], ["--daily-unfollow-cap", "1.5"]):
            self.assertEqual(self.cli(*base, *extra), 2, extra)
            self.assertIn("integer of 0 or more", self.last_out)
        self.assertEqual(self.cli(*base, "--max-unfollow-per-run", "0", "--daily-unfollow-cap", "0"), 0, self.last_out)
        raw = tomllib.loads((self.data_dir / "config.toml").read_text())
        self.assertEqual((raw["limits"]["max_unfollow_per_run"], raw["limits"]["daily_unfollow_cap"]), (0, 0))

    def test_init_use_defaults_missing_required_errors(self):
        self.assertEqual(self.cli("init", "--use-defaults"), 2)
        self.assertIn("--client-id", self.last_out)
        self.assertIn("--expected-username", self.last_out)
        self.assertEqual(getattr(self, "prompts", []), [])
        self.assertFalse((self.data_dir / "config.toml").exists())

    def test_example_and_use_defaults_have_empty_protected_list(self):
        """The shipped example and `init --use-defaults` both protect nobody."""
        cfg = xu.read_config_toml(TOOL / "config.example.toml")
        self.assertEqual(cfg["protected_accounts"], [])
        self.assertEqual(self.cli("init", "--client-id", "CID", "--public",
                                  "--expected-username", "tester", "--use-defaults"), 0, self.last_out)
        self.assertEqual(getattr(self, "prompts", []), [])
        raw = tomllib.loads((self.data_dir / "config.toml").read_text())
        self.assertEqual(raw.get("protected_accounts", []), [])
        self.assertIn("Protected accounts:    (none)", self.last_out)
        self.assertNotIn("WARNING: no protected_accounts", self.last_out)

    def test_init_reasks_bad_input(self):

        """Invalid answers are rejected and the same question is asked again."""
        self.inputs = [
            "",                  # empty client id -> re-ask
            "CIDOK",
            "banana",            # bad app type -> re-ask
            "confidential",
            "",                  # empty secret -> re-ask (getpass)
            "s3cret-value",
            "not-a-url",         # bad redirect -> re-ask
            "http://127.0.0.1:8765/callback",
            "bad handle!!",      # invalid username -> re-ask
            "@Ok_User",
            "abc",               # non-numeric user id -> re-ask
            "12345",
            "no spaces",         # bad protected handle -> re-ask
            "ok_friend",
            "",                  # finish protected
            "-3",                # negative max -> re-ask
            "1.5",               # non-integer max -> re-ask
            "10",
            "nope",              # bad daily -> re-ask
            "20",
            "file",              # bad write confirm -> re-ask
            "y",
        ]
        self.assertEqual(self.cli("init"), 0, self.last_out)
        self.assertEqual(self.inputs, [])
        self.assertTrue(getattr(self, "secret_prompts", []), "secret should be asked via GETPASS")
        raw = tomllib.loads((self.data_dir / "config.toml").read_text())
        self.assertEqual(raw["app"]["client_id"], "CIDOK")
        self.assertEqual(raw["app"]["client_secret"], "s3cret-value")
        self.assertEqual(raw["account"]["expected_username"], "Ok_User")
        self.assertEqual(raw["account"]["expected_user_id"], "12345")
        self.assertEqual(raw["limits"]["max_unfollow_per_run"], 10)
        self.assertEqual(raw["limits"]["daily_unfollow_cap"], 20)
        self.assertEqual(raw["protected_accounts"], [{"username": "ok_friend"}])
        self.assertNotIn("s3cret-value", self.last_out)
        self.assertIn("set, hidden", self.last_out)

    def test_init_existing_config_asks_unless_force(self):
        self.assertEqual(self.cli("init", "--client-id", "A", "--public",
                                  "--expected-username", "first", "--use-defaults"), 0, self.last_out)
        first = (self.data_dir / "config.toml").read_text()
        self.inputs = ["n"]
        self.assertEqual(self.cli("init", "--client-id", "B", "--public",
                                  "--expected-username", "second"), 1, self.last_out)
        self.assertIn("already exists", self.last_out)
        self.assertEqual((self.data_dir / "config.toml").read_text(), first)
        self.assertEqual(self.cli("init", "--client-id", "C", "--public",
                                  "--expected-username", "third", "--use-defaults"), 2, self.last_out)
        self.assertIn("--force", self.last_out)
        self.assertEqual((self.data_dir / "config.toml").read_text(), first)
        self.assertEqual(self.cli("init", "--client-id", "D", "--public",
                                  "--expected-username", "fourth", "--force", "--use-defaults"), 0, self.last_out)
        raw = tomllib.loads((self.data_dir / "config.toml").read_text())
        self.assertEqual(raw["app"]["client_id"], "D")
        self.assertEqual(raw["account"]["expected_username"], "fourth")

    def test_full_flow_stays_inside_data_dir(self):
        """init, build, preview, dry-run and status write only inside --data-dir."""
        def snapshot(base: Path):
            skip = {".git", "__pycache__", ".tmp", ".pytest_cache"}
            found = set()
            for p in base.rglob("*"):
                if any(part in skip for part in p.parts):
                    continue
                if p.is_file():
                    found.add(p.relative_to(base).as_posix())
            return found

        before = snapshot(TOOL)
        write_csv(self.data_dir / "unfollow.csv", [row("11", "a"), row("12", "b")])
        self.assertEqual(self.cli("init", "--client-id", "CID", "--public", "--expected-username", "tester", "--use-defaults"), 0,
                         self.last_out)
        self.assertEqual(stat.S_IMODE(self.data_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.data_dir / "config.toml").st_mode), 0o600)
        self.assertEqual(self.cli("build"), 0, self.last_out)
        self.assertEqual(self.cli("preview"), 0, self.last_out)
        self.assertEqual(self.cli("run"), 0, self.last_out)  # dry run: no requests
        self.assertIn("DRY RUN", self.last_out)
        self.assertEqual(self.cli("status"), 0, self.last_out)
        self.assertEqual(snapshot(TOOL), before)
        for name in ("config.toml", "queue.json"):
            self.assertTrue((self.data_dir / name).is_file(), name)
        self.assertFalse((self.data_dir / "results.csv").exists())
        self.assertFalse((self.data_dir / "tokens.json").exists())

    def test_render_config_rejects_unknown_template_key(self):
        with self.assertRaises(xu.Stop):
            xu.render_config("[app]\nclient_id = \"\"\n", {"daily_unfollow_cap": 3})


class TestHygiene(unittest.TestCase):
    def test_token_file_mode_and_tighten(self):
        with tempfile.TemporaryDirectory() as d:
            p = xu.Paths(Path(d))
            xu.save_tokens(p, {"access_token": "AAAAAAAAAA", "refresh_token": "BBBBBBBBBB", "expires_in": 7200})
            self.assertEqual(stat.S_IMODE(os.stat(p.tokens).st_mode), 0o600)
            os.chmod(p.tokens, 0o644)
            xu.load_tokens(p)
            self.assertEqual(stat.S_IMODE(os.stat(p.tokens).st_mode), 0o600)

    def test_redact(self):
        xu._SECRETS.clear()
        xu.remember_secret("SUPERSECRETTOKEN")
        self.assertEqual(xu.redact("x SUPERSECRETTOKEN y"), "x [REDACTED] y")
        xu._SECRETS.clear()

    def test_help_for_every_command(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for cmd in [[], ["init"], ["auth"], ["whoami"], ["build"], ["preview"], ["status"], ["run"]]:
            r = subprocess.run([sys.executable, "-B", str(TOOL / "xunfollow.py"), *cmd, "--help"],
                               capture_output=True, text=True, env=env, cwd=str(TOOL))
            self.assertEqual(r.returncode, 0, (cmd, r.stderr))
            self.assertIn("usage:", r.stdout)

    def test_py_compile_all_files(self):
        with tempfile.TemporaryDirectory() as d:
            for f in [TOOL / "xunfollow.py", *sorted((TOOL / "tests").glob("*.py"))]:
                py_compile.compile(str(f), cfile=str(Path(d) / (f.name + "c")), doraise=True)

    def test_no_selenium_or_third_party_imports(self):
        src = (TOOL / "xunfollow.py").read_text()
        for bad in ("selenium", "requests", "cookie", "webdriver"):
            self.assertNotIn("import " + bad, src)
        example = tomllib.loads((TOOL / "config.example.toml").read_text())
        self.assertEqual(example["app"]["redirect_uri"], "http://127.0.0.1:8765/callback")
        self.assertFalse((TOOL / "config.example.json").exists())

    def test_no_personal_defaults_in_code(self):
        self.assertEqual((xu.DEFAULT_CONFIG["expected_username"], xu.DEFAULT_CONFIG["expected_user_id"]), ("", ""))
        example = tomllib.loads((TOOL / "config.example.toml").read_text())
        self.assertEqual(example["account"], {"expected_username": "", "expected_user_id": ""})
        self.assertEqual(example["app"]["client_id"], "")
        with self.assertRaises(xu.Stop):  # identity unset -> never write
            xu.verify_identity(dict(xu.DEFAULT_CONFIG), {"id": "1", "username": "anyone"})
        for f in [TOOL / "xunfollow.py", TOOL / "config.example.toml", TOOL / "README.md",
                  *sorted((TOOL / "tests").glob("*.py"))]:
            self.assertNotIn("dui" + "7", f.read_text(), f)

    def test_author_header_and_docstrings(self):
        import ast
        header = [
            "# SPDX-License-Identifier: MIT",
            "# Copyright (c) 2026 Spare Cycles Lab <sparecycleslab@gmail.com>",
            "# Author: Spare Cycles Lab <sparecycleslab@gmail.com>",
        ]
        for f in [TOOL / "xunfollow.py", TOOL / "config.example.toml", TOOL / "run_tests.sh", TOOL / ".gitignore",
                  TOOL / "tests" / "test_xunfollow.py"]:
            lines = f.read_text().splitlines()
            start = 1 if lines and lines[0].startswith("#!") else 0
            self.assertEqual(lines[start:start + 3], header, f)
        tree = ast.parse((TOOL / "xunfollow.py").read_text())
        missing = [n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))
                   and not ast.get_docstring(n)]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
