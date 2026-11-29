#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Spare Cycles Lab <sparecycleslab@gmail.com>
# Author: Spare Cycles Lab <sparecycleslab@gmail.com>
"""X Unfollow - unfollow a curated list of X accounts through the official X API v2.

No browser automation, no Selenium, no cookies, no scraping. Python standard library only.

Commands: init, auth, whoami, build, preview, status, run. See README.md.
Settings live in config.toml (template: config.example.toml). Needs Python 3.11+ (tomllib).
"""
from __future__ import annotations

# Release metadata; VERSION is the alias used by --version and the HTTP User-Agent.
__version__ = "2.0.3"
__author__ = "Spare Cycles Lab <sparecycleslab@gmail.com>"
__license__ = "MIT"
VERSION = __version__

import argparse
import base64
import csv
import getpass
import hashlib
import http.server
import json
import os
import random
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

MIN_PYTHON = (3, 11)  # oldest version this tool supports
if sys.version_info < MIN_PYTHON:  # tomllib (the config.toml reader) is part of Python only from 3.11
    sys.stderr.write("X Unfollow needs Python %d.%d or newer (this is %d.%d). Install a newer Python 3 and run it "
                     "again, e.g.  python3.12 xunfollow.py ...\n" % (*MIN_PYTHON, *sys.version_info[:2]))
    sys.exit(1)
import tomllib  # noqa: E402

TOOL_DIR = Path(__file__).resolve().parent  # directory containing this script

# Built-in defaults for every setting, grouped like the [sections] of config.toml.
# A setting missing from config.toml falls back to the value here.
# config.example.toml documents each one for users.
CONFIG_SCHEMA: dict[str, dict | list] = {
    "app": {
        "client_id": "",
        "client_secret": "",
        "redirect_uri": "http://127.0.0.1:8765/callback",
        "scopes": "tweet.read users.read follows.write offline.access",
    },
    "account": {
        "expected_username": "",
        "expected_user_id": "",
    },
    "limits": {
        "max_unfollow_per_run": 25,
        "daily_unfollow_cap": 40,
        "delay_min_seconds": 20,
        "delay_max_seconds": 40,
    },
    "timeouts": {
        "http_timeout_seconds": 30,
        "auth_callback_timeout_seconds": 300,
        "token_refresh_margin_seconds": 60,
    },
    "files": {
        "source_csv": "unfollow.csv",
    },
    "x_api": {
        "api_base": "https://api.x.com",
        "authorize_url": "https://x.com/i/oauth2/authorize",
    },
    # [[protected_accounts]] is a top-level TOML array of tables, not a [section] of key = value
    # settings. The default is an empty list (nothing protected).
    "protected_accounts": [],
}
# Maps each scalar setting name to its [section]. Array-of-tables keys are omitted.
SETTING_SECTION = {k: sec for sec, keys in CONFIG_SCHEMA.items() if isinstance(keys, dict) for k in keys}
# Flat defaults for every CONFIG_SCHEMA entry, including the top-level array of tables.
DEFAULT_CONFIG: dict = {}
for _sec, _keys in CONFIG_SCHEMA.items():
    if isinstance(_keys, dict):
        DEFAULT_CONFIG.update(_keys)
    else:
        DEFAULT_CONFIG[_sec] = list(_keys)  # copy so callers can mutate the list safely

# Safety constants: not configurable.
MIN_DELAY_FLOOR = 10  # minimum pause between unfollows; cannot be lowered in config
TOKEN_LIFETIME_FALLBACK = 7200  # seconds, if X does not say how long an access token lives

DONE_STATUSES = {"unfollowed", "skipped_not_found"}  # progress statuses that should not be retried
RESULTS_HEADER = ["timestamp_local", "user_id", "username", "status", "http", "note"]  # columns in results.csv

# Hooks that tests replace to avoid real sleeps, prompts, or a browser.
SLEEP = time.sleep
INPUT = input  # questionnaire and confirmations; tests replace this
GETPASS = getpass.getpass  # secret prompts; tests replace this so nothing is echoed
OPEN_BROWSER = webbrowser.open
NOW = time.time
_UNSET = object()  # sentinel meaning "this option was not passed"


class Stop(Exception):
    """Abort the current command with a clear message (exit code 2)."""


# --------------------------------------------------------------------------- paths & files
def ensure_data_dir(path: Path) -> Path:
    """Create the data folder if needed and set its mode to 700 (only you can list or read it)."""
    path = Path(path)
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


class Paths:
    """Holds every user-data path the tool reads or writes; all of them live in the data folder."""
    def __init__(self, data_dir: Path):
        """Create the data folder (mode 700) and derive config, token, queue, progress and result paths."""
        self.data_dir = ensure_data_dir(data_dir)
        self.config = self.data_dir / "config.toml"
        self.config_example = TOOL_DIR / "config.example.toml"  # template stays with the tool, not in data/
        self.tokens = self.data_dir / "tokens.json"
        self.queue = self.data_dir / "queue.json"
        self.progress = self.data_dir / "progress.json"
        self.results = self.data_dir / "results.csv"


def tool_command(*parts: str, paths: "Paths | None" = None) -> str:
    """A './xunfollow.py ...' command; includes --data-dir when it is not the default folder."""
    bits = ["./xunfollow.py"]
    if paths is not None and paths.data_dir.resolve() != (TOOL_DIR / "data").resolve():
        bits.extend(["--data-dir", str(paths.data_dir)])
    bits.extend(parts)
    return " ".join(bits)


def write_json_atomic(path: Path, data, mode: int = 0o644) -> None:
    """Write JSON via a temp file + rename so a crash never leaves a half-written file."""
    write_text_atomic(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode)


def write_text_atomic(path: Path, text: str, mode: int = 0o644) -> None:
    """Write text via a temp file + rename so a crash never leaves a half-written file."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.chmod(str(tmp), mode)
    os.replace(str(tmp), str(path))
    os.chmod(str(path), mode)


def read_json(path: Path, default=None):
    """Load a JSON file, or return default if it does not exist."""
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


# --------------------------------------------------------------------------- config (config.toml)
def normalize_protected(entries, source: str) -> list[dict]:
    """Validate the protected_accounts list and return entries with a string user_id and lower-case username."""
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise Stop(f"{source}: protected_accounts must be a list of [[protected_accounts]] blocks.")
    result = []
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            raise Stop(f"{source}: protected account #{n} must be a block with user_id and/or username.")
        uid = e.get("user_id", "")
        if isinstance(uid, bool) or not isinstance(uid, (str, int)):
            raise Stop(f"{source}: protected account #{n}: user_id must be a number in quotes, e.g. \"123456789\".")
        uid = str(uid).strip()
        name = e.get("username", "")
        if not isinstance(name, str):
            raise Stop(f"{source}: protected account #{n}: username must be text in quotes, e.g. \"example\".")
        name = name.strip().lstrip("@").lower()
        if uid and not uid.isdigit():
            raise Stop(f"{source}: protected account #{n}: user_id {uid!r} is not a numeric X user ID.")
        if not uid and not name:
            raise Stop(f"{source}: protected account #{n} needs a user_id or a username.")
        result.append({"user_id": uid, "username": name, "note": str(e.get("note", "") or "")})
    return result


def parse_non_negative_int(value, *, name: str = "value", allow_text: bool = False) -> int:
    """Accept an integer of 0 or more; reject booleans, negatives and non-integers.

    If allow_text is true, a decimal digit string (optional leading + or -) is also accepted.
    """
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{name} must be an integer of 0 or more (got {value!r}).")
    if isinstance(value, int):
        n = value
    elif allow_text and isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip()):
        n = int(value.strip(), 10)
    else:
        raise ValueError(f"{name} must be an integer of 0 or more (got {value!r}).")
    if n < 0:
        raise ValueError(f"{name} must be an integer of 0 or more (got {n}).")
    return n


def cli_non_negative_int(option: str):
    """Return an argparse type that accepts an integer of 0 or more."""
    def convert(text: str) -> int:
        """Parse one CLI token as an integer of 0 or more."""
        try:
            return parse_non_negative_int(text, name=option, allow_text=True)
        except ValueError as e:
            raise argparse.ArgumentTypeError(str(e)) from None
    return convert


def check_setting_types(cfg: dict, source: str) -> None:
    """Stop with a clear message if a setting has the wrong type or an impossible value."""
    for k in DEFAULT_CONFIG:
        if k not in SETTING_SECTION:  # array-of-tables (protected_accounts), checked separately
            continue
        v = cfg[k]
        default = DEFAULT_CONFIG[k]
        if isinstance(default, int) and not isinstance(default, bool):
            try:
                cfg[k] = parse_non_negative_int(v, name=f"[{SETTING_SECTION[k]}] {k}", allow_text=False)
            except ValueError:
                raise Stop(f"{source}: [{SETTING_SECTION[k]}] {k} must be an integer of 0 or more, without quotes "
                           f"(got {v!r}).") from None
        elif k == "expected_user_id" and isinstance(v, int) and not isinstance(v, bool):
            cfg[k] = str(v)  # accept an unquoted integer
        elif not isinstance(v, str):
            raise Stop(f"{source}: [{SETTING_SECTION[k]}] {k} must be text in \"quotes\" (got {v!r}).")
    if cfg["expected_user_id"] and not str(cfg["expected_user_id"]).isdigit():
        raise Stop(f"{source}: expected_user_id must be your numeric X user ID (got {cfg['expected_user_id']!r}).")


def config_from_data(raw: dict, source: str) -> dict:
    """Turn parsed TOML (sections plus optional [[protected_accounts]]) into one flat settings dict."""
    cfg = dict(DEFAULT_CONFIG)
    unknown = []
    for key, val in raw.items():
        if key == "protected_accounts" or key.startswith("_"):
            continue  # [[protected_accounts]] is an array of tables, handled below
        if key in CONFIG_SCHEMA and isinstance(val, dict):
            for k, v in val.items():
                if k in CONFIG_SCHEMA[key]:
                    cfg[k] = v
                else:
                    unknown.append(f"{key}.{k}")
        elif key in SETTING_SECTION:  # also accept a setting outside its [section]
            cfg[key] = val
        else:
            unknown.append(key)
    if unknown:
        err(f"WARNING: {source}: unknown setting(s) ignored: {', '.join(unknown)} (see config.example.toml)")
    if "protected_accounts" in raw:
        cfg["protected_accounts"] = normalize_protected(raw["protected_accounts"], source)
    else:
        cfg["protected_accounts"] = []
    check_setting_types(cfg, source)
    return cfg


def read_config_toml(path: Path) -> dict:
    """Parse a config.toml file into a flat settings dict; stop with the line number on a syntax error."""
    try:
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as e:
        raise Stop(f"{path} is not valid TOML: {e}. Compare it with config.example.toml.")
    return config_from_data(raw, str(path))


def load_config(paths: Paths, required: bool = True) -> dict:
    """Load config.toml; without one, use the example's defaults if not required."""
    if paths.config.exists():
        cfg = read_config_toml(paths.config)
    elif not required:
        if paths.config_example.exists():
            cfg = read_config_toml(paths.config_example)
        else:
            cfg = config_from_data({}, "built-in defaults")
    else:
        raise Stop(f"No config.toml in {paths.data_dir}. Run:  {tool_command('init', paths=paths)}")
    return cfg


def source_csv_path(cfg: dict, data_dir: Path) -> Path:
    """Default unfollow list CSV from config; a relative path is taken relative to the data folder."""
    p = Path(os.path.expanduser(cfg.get("source_csv") or DEFAULT_CONFIG["source_csv"]))
    return p if p.is_absolute() else data_dir / p


def toml_value(v) -> str:
    """Render a Python bool/int/float/str as a TOML value (strings as escaped basic strings)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v)
    parts = []
    for ch in str(v):
        if ch == "\\":
            parts.append("\\\\")
        elif ch == '"':
            parts.append('\\"')
        elif ch == "\n":
            parts.append("\\n")
        elif ch == "\t":
            parts.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            parts.append(f"\\u{ord(ch):04x}")
        else:
            parts.append(ch)
    return '"' + "".join(parts) + '"'


def render_protected(protected: list[dict]) -> str:
    """Render [[protected_accounts]] blocks for config.toml."""
    blocks = []
    for e in protected:
        lines = ["[[protected_accounts]]"]
        for k in ("username", "user_id", "note"):
            if e.get(k):
                lines.append(f"{k} = {toml_value(str(e[k]))}")
        blocks.append("\n".join(lines) + "\n")
    return "\n".join(blocks)


def render_config(template: str, values: dict, protected: list[dict] | None = None) -> str:
    """Fill values into the commented config template line by line, keeping every comment; verify the result."""
    lines = template.splitlines(keepends=True)
    section = None
    done = set()
    header = re.compile(r"^\[\[?\s*([A-Za-z0-9_.-]+)\s*\]\]?\s*(#.*)?$")
    setting = re.compile(r"^([A-Za-z0-9_]+)\s*=")
    for i, line in enumerate(lines):
        stripped = line.strip()
        m = header.match(stripped)
        if m:
            section = m.group(1)
            continue
        m = setting.match(stripped)
        if (m and section in CONFIG_SCHEMA and isinstance(CONFIG_SCHEMA[section], dict)
                and m.group(1) in CONFIG_SCHEMA[section] and m.group(1) in values):
            key = m.group(1)
            indent = line[: len(line) - len(line.lstrip())]
            lines[i] = f"{indent}{key} = {toml_value(values[key])}\n"
            done.add(key)
    missing = [k for k in values if k not in done]
    if missing:
        raise Stop("The config template has no line for: " + ", ".join(missing) + ". Use the original "
                   "config.example.toml from the tool's repository.")
    text = "".join(lines)
    if protected is not None:
        start = re.search(r"^\[\[protected_accounts\]\]\s*$", text, re.M)
        body = render_protected(protected) if protected else "# (no protected accounts)\n"
        text = (text[: start.start()] if start else text.rstrip("\n") + "\n\n") + body
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:  # pragma: no cover - would be a bug in this function
        raise Stop(f"Internal error: generated config.toml is not valid TOML ({e}). Nothing was written.")
    cfg = config_from_data(raw, "generated config.toml")
    for k, v in values.items():
        if cfg[k] != v and str(cfg[k]) != str(v):
            raise Stop(f"Internal error: setting {k} did not survive writing config.toml. Nothing was written.")
    return text


def local_today() -> str:
    """Today's date (YYYY-MM-DD) in local time; used for the daily unfollow cap."""
    return time.strftime("%Y-%m-%d", time.localtime(NOW()))


def local_stamp(ts: float | None = None) -> str:
    """Human-readable local timestamp for logs and results."""
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(NOW() if ts is None else ts))


# --------------------------------------------------------------------------- secrets hygiene
_SECRETS: set[str] = set()  # tokens and secrets to mask in printed output


def remember_secret(value) -> None:
    """Register a token or secret so redact() masks it in all output."""
    if isinstance(value, str) and len(value) >= 6:
        _SECRETS.add(value)


def redact(text) -> str:
    """Replace every remembered secret in text with [REDACTED]."""
    text = str(text)
    for s in sorted(_SECRETS, key=len, reverse=True):
        text = text.replace(s, "[REDACTED]")
    return text


def out(*parts) -> None:
    """Print to stdout with secrets redacted."""
    print(redact(" ".join(str(p) for p in parts)), flush=True)


def err(*parts) -> None:
    """Print to stderr with secrets redacted."""
    print(redact(" ".join(str(p) for p in parts)), file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- PKCE / OAuth helpers
def make_code_verifier() -> str:
    """Create a random PKCE code verifier for the OAuth sign-in."""
    v = secrets.token_urlsafe(64)  # 86 chars from the unreserved set, within RFC 7636's 43..128
    assert 43 <= len(v) <= 128
    return v


def code_challenge_s256(verifier: str) -> str:
    """Derive the PKCE S256 code challenge from the verifier."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_authorize_url(cfg: dict, state: str, challenge: str) -> str:
    """Build the X authorization URL the user opens to approve the app."""
    params = {
        "response_type": "code",
        "client_id": cfg["client_id"],
        "redirect_uri": cfg["redirect_uri"],
        "scope": cfg["scopes"],
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return cfg["authorize_url"] + "?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)


def parse_callback(url_or_query: str, expected_state: str, paths: "Paths | None" = None) -> str:
    """Return the authorization code from a callback URL/query; verify state."""
    s = url_or_query.strip()
    query = urllib.parse.urlsplit(s).query if "?" in s or "://" in s else s
    q = urllib.parse.parse_qs(query)
    if "error" in q:
        desc = q.get("error_description", [""])[0]
        raise Stop(f"X returned an authorization error: {q['error'][0]} {desc}".strip())
    state = q.get("state", [None])[0]
    if state is None or not secrets.compare_digest(state, expected_state):
        raise Stop("OAuth state mismatch: the callback did not come from the sign-in this tool started. "
                   f"Nothing was saved. Run `{tool_command('auth', paths=paths)}` again.")
    code = q.get("code", [None])[0]
    if not code:
        raise Stop(f"The callback had no authorization code. Run `{tool_command('auth', paths=paths)}` again.")
    return code


# --------------------------------------------------------------------------- HTTP
class HttpResult:
    """Minimal HTTP response: status, lower-cased headers and raw body."""
    def __init__(self, status: int, headers: dict, body: bytes):
        """Store status, headers (lower-cased) and body."""
        self.status = status
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.body = body

    def json(self):
        """Parse the body as JSON, or return None if it is not JSON."""
        try:
            return json.loads(self.body.decode("utf-8") or "null")
        except (ValueError, UnicodeDecodeError):
            return None


def http_request(method: str, url: str, headers: dict | None = None, data: bytes | None = None,
                 timeout: float = DEFAULT_CONFIG["http_timeout_seconds"]) -> HttpResult:
    """Send one HTTP request with urllib; HTTP errors are returned, network errors stop the run."""
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    req.add_header("User-Agent", f"XUnfollow/{VERSION} (python-urllib; personal account maintenance)")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return HttpResult(resp.status, dict(resp.headers.items()), resp.read())
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read()
        except Exception:
            pass
        return HttpResult(e.code, dict(e.headers.items()) if e.headers else {}, body)
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
        raise Stop(f"Network error talking to X ({method} {urllib.parse.urlsplit(url).path}): {e}. "
                   "Nothing else was attempted; run again when the connection is back.")


def describe_x_error(res: HttpResult) -> str:
    """Human summary of X's error JSON (title/detail/type/errors). Never includes tokens."""
    d = res.json()
    if not isinstance(d, dict):
        snippet = res.body[:300].decode("utf-8", "replace") if res.body else ""
        return f"HTTP {res.status}" + (f": {snippet}" if snippet else "")
    bits = []
    for k in ("title", "detail", "type", "reason", "error", "error_description", "client_id", "required_enrollment",
              "registration_url"):
        if d.get(k) and k != "client_id":
            bits.append(f"{k}: {d[k]}")
    for e in d.get("errors", []) or []:
        if isinstance(e, dict):
            bits.append("error: " + "; ".join(f"{k}={e[k]}" for k in ("title", "detail", "message", "code", "type")
                                              if k in e))
    return f"HTTP {res.status} - " + (" | ".join(bits) if bits else "(no details)")


def basic_auth_header(client_id: str, client_secret: str) -> str:
    """Build the HTTP Basic auth header for confidential (client secret) apps."""
    raw = f"{client_id}:{client_secret}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def token_request(cfg: dict, form: dict) -> dict:
    """POST to /2/oauth2/token. Public client: client_id in body. Confidential: Basic auth header."""
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    form = dict(form)
    if cfg.get("client_secret"):
        remember_secret(cfg["client_secret"])
        headers["Authorization"] = basic_auth_header(cfg["client_id"], cfg["client_secret"])
    else:
        form["client_id"] = cfg["client_id"]
    for k in ("code", "code_verifier", "refresh_token"):
        remember_secret(form.get(k))
    res = http_request("POST", cfg["api_base"].rstrip("/") + "/2/oauth2/token", headers,
                       urllib.parse.urlencode(form).encode("ascii"), timeout=float(cfg["http_timeout_seconds"]))
    d = res.json()
    if res.status != 200 or not isinstance(d, dict) or not d.get("access_token"):
        raise Stop("Token request failed: " + describe_x_error(res) +
                   "\nCheck the Client ID (and Client Secret for confidential apps), that the callback URL in your "
                   "app's user authentication settings is exactly " + cfg["redirect_uri"] +
                   ", and that you finished the sign-in within 30 seconds of approving.")
    remember_secret(d.get("access_token"))
    remember_secret(d.get("refresh_token"))
    return d


def save_tokens(paths: Paths, tok: dict, previous: dict | None = None) -> dict:
    """Store access/refresh tokens in tokens.json (mode 600) with their expiry time."""
    now = NOW()
    data = {
        "token_type": tok.get("token_type", "bearer"),
        "access_token": tok["access_token"],
        "refresh_token": tok.get("refresh_token") or (previous or {}).get("refresh_token"),
        "scope": tok.get("scope", (previous or {}).get("scope", "")),
        "expires_at": now + float(tok.get("expires_in", TOKEN_LIFETIME_FALLBACK)),
        "obtained_at_local": local_stamp(now),
    }
    write_json_atomic(paths.tokens, data, mode=0o600)
    return data


def load_tokens(paths: Paths) -> dict:
    """Read tokens.json, tighten its permissions and register the tokens as secrets."""
    t = read_json(paths.tokens)
    if not t or not t.get("access_token"):
        raise Stop(f"Not signed in yet (no tokens.json). Run:  {tool_command('auth', paths=paths)}")
    try:
        mode = os.stat(paths.tokens).st_mode & 0o777
        if mode & 0o077:
            os.chmod(paths.tokens, 0o600)
    except OSError:
        pass
    remember_secret(t.get("access_token"))
    remember_secret(t.get("refresh_token"))
    return t


# --------------------------------------------------------------------------- API client
def forbidden_help(paths: "Paths | None" = None) -> str:
    """Explanation printed when X answers HTTP 403."""
    auth = tool_command("auth", paths=paths)
    return f"""X refused this request (HTTP 403). Nothing more will be attempted this run.
Possible causes:
  1. App permissions: in your app's user authentication settings, permissions must be "Read and write".
     After changing them, run `{auth}` again (old tokens keep the old permissions).
  2. Missing scope: the sign-in must include follows.write (this tool requests it; re-run `{auth}`).
  3. No credits: add credits to your X developer account (pay-per-use). A negative balance blocks requests.
  4. Endpoint not available to your account type: X's changelog (Apr 16, 2026, effective Apr 20, 2026) says
     "Following, Likes, and Quote-Posts via the API have been removed from all self-serve tiers."
     If X's error mentions access level, product, tier or enrollment, unfollow via the API is not open to
     self-serve accounts and the remaining option is unfollowing by hand on x.com.
  5. The app or the account is suspended/restricted - check the Developer Console and your email."""


def unauthorized_help(paths: "Paths | None" = None) -> str:
    """Explanation printed when X still answers HTTP 401 after one token refresh."""
    auth = tool_command("auth", paths=paths)
    cfg = str(paths.config) if paths is not None else "config.toml"
    return f"""X still says the sign-in is not valid (HTTP 401) after one token refresh.
Run `{auth}` again. If the error persists, check that the app's Client ID/Secret in
{cfg} are current (regenerating keys invalidates old ones)."""


class XClient:
    """Thin X API v2 client: adds the bearer token and refreshes it when needed."""
    def __init__(self, cfg: dict, paths: Paths):
        """Load tokens and remember config and the API base URL."""
        self.cfg = cfg
        self.paths = paths
        self.tokens = load_tokens(paths)
        self.base = cfg["api_base"].rstrip("/")
        self.request_count = 0

    def refresh(self) -> None:
        """Get a new access token with the refresh token and save it."""
        rt = self.tokens.get("refresh_token")
        if not rt:
            raise Stop("The access token expired and there is no refresh token (offline.access missing). "
                       f"Run `{tool_command('auth', paths=self.paths)}` again.")
        out("Refreshing the X access token...")
        tok = token_request(self.cfg, {"grant_type": "refresh_token", "refresh_token": rt})
        self.tokens = save_tokens(self.paths, tok, previous=self.tokens)

    def call(self, method: str, path: str) -> HttpResult:
        """Make an authenticated API call; refresh and retry once on 401."""
        margin = float(self.cfg["token_refresh_margin_seconds"])
        if self.tokens.get("expires_at") and self.tokens["expires_at"] - NOW() < margin and self.tokens.get("refresh_token"):
            self.refresh()
        refreshed = False
        while True:
            headers = {"Authorization": "Bearer " + self.tokens["access_token"], "Accept": "application/json"}
            self.request_count += 1
            res = http_request(method, self.base + path, headers, timeout=float(self.cfg["http_timeout_seconds"]))
            if res.status == 401 and not refreshed:
                refreshed = True
                self.refresh()
                continue
            if res.status == 401:
                raise Stop(unauthorized_help(self.paths) + "\nX said: " + describe_x_error(res))
            return res

    def me(self) -> dict:
        """Return the signed-in account (id, username, name) from /2/users/me."""
        res = self.call("GET", "/2/users/me")
        d = res.json()
        if res.status == 403:
            raise Stop(forbidden_help(self.paths) + "\nX said: " + describe_x_error(res))
        if res.status == 429:
            raise Stop("Rate limited on /2/users/me. " + rate_limit_text(res))
        if res.status != 200 or not isinstance(d, dict) or not isinstance(d.get("data"), dict):
            raise Stop("Could not read the signed-in account: " + describe_x_error(res))
        return d["data"]

    def unfollow(self, source_id: str, target_id: str) -> HttpResult:
        """Unfollow target_id from source_id's account (DELETE following)."""
        return self.call("DELETE", f"/2/users/{source_id}/following/{target_id}")


def rate_limit_reset(res: HttpResult) -> float | None:
    """Read X's rate-limit reset time (epoch seconds) from the response headers."""
    v = res.headers.get("x-rate-limit-reset")
    try:
        return float(v) if v is not None else None
    except ValueError:
        return None


def rate_limit_text(res: HttpResult) -> str:
    """Explain in words when X's rate limit resets."""
    r = rate_limit_reset(res)
    if r is None:
        return "X did not say when the limit resets; try again in 15 minutes."
    return f"X's limit resets at {local_stamp(r)} (in about {max(0, int(r - NOW()))} s)."


def verify_identity(cfg: dict, me: dict, paths: "Paths | None" = None) -> str:
    """Stop unless the signed-in account matches the expected username and ID in config."""
    exp_user = (cfg.get("expected_username") or "").lstrip("@").lower()
    exp_id = str(cfg.get("expected_user_id") or "")
    got_user = str(me.get("username", ""))
    got_id = str(me.get("id", ""))
    cfg_file = str(paths.config) if paths is not None else "config.toml"
    if not exp_user and not exp_id:
        raise Stop(f"{cfg_file} has no expected_username/expected_user_id under [account]; refusing to write. "
                   "Set your X handle there.")
    if (exp_user and got_user.lower() != exp_user) or (exp_id and got_id != exp_id):
        raise Stop(f"IDENTITY MISMATCH: signed in as @{got_user} (id {got_id}) but config expects "
                   f"@{cfg.get('expected_username')} (id {exp_id}). Aborting; nothing was changed.")
    return got_id


# --------------------------------------------------------------------------- queue
def clean_cell(v) -> str:
    """Trim a CSV cell and drop a leading apostrophe added by spreadsheets."""
    v = (v or "").strip()
    if v.startswith("'"):
        v = v[1:]
    return v.strip()


def clean_handle(v) -> str:
    """Clean a CSV cell and strip the leading @ from a handle."""
    return clean_cell(v).lstrip("@")


def is_protected(cfg: dict, user_id: str, handle: str) -> bool:
    """True if the account matches any protected_accounts entry (by user ID, or by handle ignoring case)."""
    uid = str(user_id or "").strip()
    h = (handle or "").strip().lstrip("@").lower()
    for p in cfg.get("protected_accounts") or []:
        if (p["user_id"] and uid == p["user_id"]) or (p["username"] and h and h == p["username"]):
            return True
    return False


def protected_label(user_id: str, handle: str) -> str:
    """Describe a protected account for messages, e.g. '@example (id 123456789)'."""
    return f"@{handle or '?'} (id {user_id or '?'})"


def read_csv_rows(path: Path) -> list[dict]:
    """Read a CSV file into a list of dict rows."""
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def canonical_sha(items: list[dict]) -> str:
    """SHA-256 of the queue items, used to detect edits after build."""
    blob = json.dumps(items, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def file_sha(path: Path) -> str:
    """SHA-256 of a file's bytes, recorded so the queue's source can be traced."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build_queue(source: Path, extra_ids=(), extra_csvs=(), cfg: dict | None = None
                ) -> tuple[dict, dict]:
    """Combine the source CSV and extras into a deduplicated, validated queue without protected accounts."""
    cfg = cfg if cfg is not None else DEFAULT_CONFIG
    stats = {"source_rows": 0, "not_unfollow_disposition": 0, "checked_in_source": 0,
             "protected_excluded": 0, "bad_id": 0, "duplicates": 0, "extra_added": 0}
    items: list[dict] = []
    seen: set[str] = set()

    def add(uid, handle, name, reason, origin):
        """Validate one account and append it to the queue, counting why skipped ones were skipped."""
        if not uid.isdigit() or len(uid) > 19:
            stats["bad_id"] += 1
            return False
        if is_protected(cfg, uid, handle):
            stats["protected_excluded"] += 1
            return False
        if uid in seen:
            stats["duplicates"] += 1
            return False
        seen.add(uid)
        items.append({"user_id": uid, "username": handle, "name": name, "reason": reason, "origin": origin})
        return True

    for r in read_csv_rows(Path(source)):
        stats["source_rows"] += 1
        if (r.get("disposition") or "").strip() != "unfollow":
            stats["not_unfollow_disposition"] += 1
            continue
        if (r.get("cleanup_status") or "").strip() == "checked":
            stats["checked_in_source"] += 1
            continue
        lines = (r.get("reason") or "").strip().splitlines()
        reason = (r.get("category") or "").strip() or (lines[0] if lines else "")
        add(clean_cell(r.get("user_id")), clean_handle(r.get("handle")), (r.get("name") or "").strip(),
            (reason or "")[:200], "unfollow-list")
    for x in extra_ids:
        for uid in str(x).replace(" ", ",").split(","):
            uid = clean_cell(uid)
            if uid and add(uid, "", "", "added explicitly with --extra-ids", "extra-ids"):
                stats["extra_added"] += 1
    for p in extra_csvs:
        for r in read_csv_rows(Path(p)):
            if (r.get("cleanup_status") or "").strip() == "checked":
                stats["checked_in_source"] += 1
                continue
            uid = clean_cell(r.get("user_id"))
            if add(uid, clean_handle(r.get("handle") or r.get("username")), (r.get("name") or "").strip(),
                   "added explicitly with --extra-csv " + Path(p).name, "extra-csv"):
                stats["extra_added"] += 1
    queue = {
        "format": "xunfollow-queue",
        "version": 1,
        "created_local": local_stamp(),
        "source": {"path": str(source), "sha256_file": file_sha(Path(source))},
        "count": len(items),
        "sha256": canonical_sha(items),
        "items": items,
    }
    return queue, stats


def load_queue(paths: Paths, cfg: dict) -> dict:
    """Read queue.json and verify its format, checksum and that no protected account is in it."""
    q = read_json(paths.queue)
    if not q:
        raise Stop(f"No {paths.queue.name} yet in {paths.data_dir}. Run:  {tool_command('build', paths=paths)}")
    if q.get("format") != "xunfollow-queue" or not isinstance(q.get("items"), list):
        raise Stop(f"{paths.queue} is not a valid X Unfollow queue. Run `{tool_command('build', paths=paths)}` again.")
    if canonical_sha(q["items"]) != q.get("sha256") or len(q["items"]) != q.get("count"):
        raise Stop(f"{paths.queue} was modified after `build` (SHA256 mismatch). "
                   f"Run `{tool_command('build', paths=paths)}` again.")
    for it in q["items"]:
        if is_protected(cfg, it.get("user_id", ""), it.get("username", "")):
            raise Stop(f"{paths.queue} contains protected account {protected_label(it.get('user_id'), it.get('username'))}"
                       f"; refusing. Run `{tool_command('build', paths=paths)}` again "
                       "(with the same --extra-csv/--extra-ids options as last time) "
                       "to rebuild the queue without it.")
    return q


# --------------------------------------------------------------------------- progress / results
def read_results(paths: Paths) -> list[dict]:
    """Read all rows from results.csv (empty list if none yet)."""
    if not paths.results.exists():
        return []
    with open(paths.results, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def append_result(paths: Paths, user_id: str, username: str, status: str, http: str | int, note: str = "") -> None:
    """Append one unfollow outcome to results.csv and flush it to disk immediately."""
    new = not paths.results.exists()
    with open(paths.results, "a", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(RESULTS_HEADER)
        w.writerow([local_stamp(), user_id, username, status, http, redact(note)[:300]])
        fh.flush()
        os.fsync(fh.fileno())


def load_progress(paths: Paths) -> dict:
    """Read progress.json and merge in finished accounts from results.csv."""
    p = read_json(paths.progress, {}) or {}
    p.setdefault("format", "xunfollow-progress")
    p.setdefault("done", {})
    p.setdefault("daily_requests", {})
    # results.csv is the append-only source of truth; merge it in.
    for r in read_results(paths):
        if r.get("status") in DONE_STATUSES and r.get("user_id"):
            p["done"].setdefault(r["user_id"], r["status"])
    return p


def save_progress(paths: Paths, p: dict) -> None:
    """Write progress.json atomically."""
    write_json_atomic(paths.progress, p)


def requests_today(paths: Paths, p: dict) -> int:
    """Count today's API write requests, for the daily unfollow cap."""
    today = local_today()
    from_results = sum(1 for r in read_results(paths)
                       if (r.get("timestamp_local") or "").startswith(today) and (r.get("http") or "").isdigit())
    return max(int(p.get("daily_requests", {}).get(today, 0)), from_results)


# --------------------------------------------------------------------------- commands
def read_template(paths: Paths) -> str:
    """Read config.example.toml, the commented template that init fills in."""
    try:
        return paths.config_example.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise Stop(f"{paths.config_example} is missing. Download the tool again; it ships with that file.")


def parse_yes_no(text: str, default: bool | None = None) -> bool | None:
    """Interpret a yes/no answer (empty uses default). Returns None if the text is not yes or no."""
    t = (text or "").strip().lower()
    if t == "" and default is not None:
        return default
    if t in {"y", "yes"}:
        return True
    if t in {"n", "no"}:
        return False
    return None


def parse_app_type(text: str, default: str | None = None) -> str:
    """Return 'public' or 'confidential'; raise ValueError if the text is not a recognized app type."""
    t = (text or "").strip().lower()
    if t == "" and default is not None:
        return default
    if t in {"public", "p", "native", "native app"}:
        return "public"
    if t in {"confidential", "c", "web", "web app", "automated", "automated app", "secret"}:
        return "confidential"
    raise ValueError("Please answer public (Native App) or confidential (Web / Automated App).")


def parse_client_id(text: str) -> str:
    """Require a non-empty Client ID (whitespace stripped)."""
    cid = (text or "").strip()
    if not cid:
        raise ValueError("A Client ID is required.")
    return cid


def parse_handle(text: str, *, allow_empty: bool = False) -> str:
    """Strip @ from a username; raise ValueError if it is empty (unless allowed) or not a valid X handle."""
    handle = clean_handle(text)
    if not handle:
        if allow_empty:
            return ""
        raise ValueError("A username is required (with or without @).")
    if not re.fullmatch(r"[A-Za-z0-9_]{1,15}", handle):
        raise ValueError(f"An X username is 1–15 letters, digits or underscores (got {handle!r}).")
    return handle


def parse_user_id(text: str, *, allow_empty: bool = True) -> str:
    """Accept a numeric X user ID, or empty if allowed; raise ValueError otherwise."""
    uid = (text or "").strip().lstrip("'")
    if not uid:
        if allow_empty:
            return ""
        raise ValueError("A numeric X user ID is required.")
    if not uid.isdigit():
        raise ValueError(f"A user ID must be numeric (got {uid!r}).")
    return uid


def parse_redirect_uri(text: str) -> str:
    """Require a redirect URI that starts with http:// or https://."""
    uri = (text or "").strip()
    if not uri or not re.match(r"https?://", uri, re.I):
        raise ValueError("The redirect URI must start with http:// or https://.")
    return uri


def parse_secret(text: str) -> str:
    """Require a non-empty Client Secret (whitespace stripped)."""
    secret = (text or "").strip()
    if not secret:
        raise ValueError("A Client Secret is required for a confidential app. "
                         "For a Native App (no secret), choose public.")
    return secret


def read_answer(prompt: str, *, secret: bool = False) -> str:
    """Read one line from INPUT or GETPASS; turn end-of-input into a Stop."""
    try:
        fn = GETPASS if secret else INPUT
        value = fn(prompt)
        return "" if value is None else str(value)
    except EOFError:
        raise Stop("No more input.")


def ask(prompt: str, *, default=None, secret: bool = False, convert=None, use_defaults: bool = False,
        provided=_UNSET, option: str | None = None):
    """Return a passed option, a --use-defaults value, or a validated answer, re-asking on bad input."""
    convert = convert or (lambda v: v if not isinstance(v, str) else v.strip())

    def apply(value):
        """Run the converter on one value (option, default, or typed answer)."""
        return convert(value)

    if provided is not _UNSET:
        try:
            return apply(provided)
        except ValueError as e:
            raise Stop(f"{option}: {e}" if option else str(e))
    if use_defaults:
        if default is None:
            raise Stop(f"{option} is required with --use-defaults." if option else "A required value is missing.")
        try:
            return apply(default)
        except ValueError as e:
            raise Stop(f"{option}: {e}" if option else str(e))
    suffix = f" [{default}]: " if default is not None else ": "
    while True:
        raw = read_answer(prompt + suffix, secret=secret)
        if secret:
            raw = raw.strip()
        if raw.strip() == "":
            if default is not None:
                try:
                    return apply(default)
                except ValueError as e:
                    out(str(e))
                    continue
            out("This value is required.")
            continue
        try:
            return apply(raw)
        except ValueError as e:
            out(str(e))


def ask_yes_no(prompt: str, *, default: bool = True, use_defaults: bool = False) -> bool:
    """Ask a yes/no question; Enter accepts the default, shown as [Y/n] or [y/N]."""
    if use_defaults:
        return default
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        ans = parse_yes_no(read_answer(prompt.rstrip() + suffix), default=default)
        if ans is None:
            out("Please answer y or n.")
            continue
        return ans


def passed(value):
    """_UNSET if the option was omitted (None), otherwise the value to feed to ask()."""
    return _UNSET if value is None else value


def collect_protected(args, use_defaults: bool) -> list[dict]:
    """Build the protected-account list from options, --use-defaults (empty), or the questionnaire."""
    if getattr(args, "no_protect", False):
        return []
    if args.protect:
        accounts = []
        seen = set()
        for raw in args.protect:
            try:
                handle = parse_handle(raw)
            except ValueError as e:
                raise Stop(f"--protect: {e}")
            key = handle.lower()
            if key in seen:
                continue
            seen.add(key)
            accounts.append({"username": handle})
        return accounts
    if use_defaults:
        return []
    accounts = []
    while True:
        handle = ask("Add a protected account (username, Enter to finish)", default="",
                     convert=lambda t: parse_handle(t, allow_empty=True), use_defaults=use_defaults)
        if not handle:
            break
        if any(clean_handle(a.get("username", "")).lower() == handle.lower() for a in accounts):
            out(f"@{handle} is already on the protected list.")
            continue
        accounts.append({"username": handle})
    return accounts


def friendly_config_path(paths: Paths) -> str:
    """config.toml path relative to the tool when possible, otherwise absolute."""
    try:
        return str(paths.config.resolve().relative_to(TOOL_DIR.resolve()))
    except ValueError:
        return str(paths.config)


def print_init_summary(values: dict, protected: list[dict], path_label: str) -> None:
    """Print the collected settings with the Client Secret masked."""
    secret = values.get("client_secret") or ""
    kind = "confidential (secret: [set, hidden])" if secret else "public (Native App, no secret)"
    uid = values.get("expected_user_id") or "not set"
    labels = [protected_label(p.get("user_id", ""), p.get("username", "")) for p in protected]
    out("Summary")
    out(f"  Client ID:             {values['client_id']}")
    out(f"  App type:              {kind}")
    out(f"  Redirect URI:          {values['redirect_uri']}")
    out(f"  Expected account:      @{values['expected_username']} (id {uid})")
    out(f"  Protected accounts:    {', '.join(labels) if labels else '(none)'}")
    out(f"  max_unfollow_per_run:  {values['max_unfollow_per_run']}")
    out(f"  daily_unfollow_cap:    {values['daily_unfollow_cap']}")
    out(f"  File:                  {path_label}")


def print_init_next_steps(paths: Paths) -> None:
    """Print the commands to run after a successful init."""
    out("Next:")
    out("  " + tool_command("auth", paths=paths))
    out("  " + tool_command("whoami", paths=paths))
    out(f"  Put your unfollow list in {paths.data_dir / 'unfollow.csv'} "
        "(rows with disposition = unfollow)")
    out("  " + tool_command("build", paths=paths))
    out("  " + tool_command("preview", paths=paths))
    out("  " + tool_command("run", "--first-test", "--execute", paths=paths))


def collect_app_credentials(args, use_defaults: bool) -> tuple[str, str]:
    """Return (client_id, client_secret) from options or the questionnaire."""
    if not use_defaults and args.client_id is None:
        out("Your OAuth 2.0 Client ID is on the app's Keys and tokens page in the X developer")
        out("portal (https://console.x.com). Create an app, set up User authentication with")
        out("OAuth 2.0, then copy the Client ID.")
    client_id = ask("Client ID", convert=parse_client_id, use_defaults=use_defaults, provided=passed(args.client_id),
                    option="--client-id")
    if args.public:
        return client_id, ""
    if args.client_secret is not None:
        try:
            return client_id, parse_secret(args.client_secret)
        except ValueError as e:
            raise Stop(f"--client-secret: {e}")
    if not use_defaults:
        out("In the app's user authentication settings, Type of App is either:")
        out("  public        Native App — no Client Secret (recommended)")
        out("  confidential  Web App or Automated App — has a Client Secret")
    app_type = ask("App type", default="public", convert=lambda t: parse_app_type(t, default="public"),
                   use_defaults=use_defaults, option="--public")
    if app_type != "confidential":
        return client_id, ""
    if use_defaults:
        raise Stop("--client-secret is required with --use-defaults for a confidential app, "
                   "or pass --public for a Native App.")
    out("The Client Secret is also on the app's Keys and tokens page. It will not be echoed.")
    secret = ask("Client Secret", secret=True, convert=parse_secret, use_defaults=False, option="--client-secret")
    return client_id, secret


def cmd_init(args, paths: Paths) -> int:
    """Command `init`: guided setup that writes config.toml from the commented template."""
    use_defaults = bool(getattr(args, "use_defaults", False))
    if args.public and args.client_secret is not None:
        raise Stop("Use either --public (Native App, no secret) or --client-secret, not both.")
    if getattr(args, "protect", None) and getattr(args, "no_protect", False):
        raise Stop("Use either --protect USERNAME or --no-protect, not both.")
    if paths.config.exists() and not args.force:
        if use_defaults:
            raise Stop(f"{paths.config} already exists. Edit it, or use `init --force` to start over.")
        out(f"{friendly_config_path(paths)} already exists.")
        if not ask_yes_no("Overwrite it?", default=False, use_defaults=False):
            out("Keeping the existing config. Nothing was changed.")
            return 1
    if use_defaults:
        missing = []
        if not (args.client_id or "").strip():
            missing.append("--client-id")
        if not (args.expected_username or "").strip():
            missing.append("--expected-username")
        if missing:
            needed = " and ".join(missing)
            verb = "is" if len(missing) == 1 else "are"
            raise Stop(f"With --use-defaults, {needed} {verb} required.")
    else:
        out(f"This will write a commented {friendly_config_path(paths)} (mode 600) from the template.")
        out("Press Enter to accept a default shown in [brackets].")

    template = read_template(paths)
    client_id, secret = collect_app_credentials(args, use_defaults)
    remember_secret(secret)

    if not use_defaults and args.redirect_uri is None:
        out("The Callback URI / Redirect URL must match your app's user authentication settings")
        out("exactly. X's docs say to use 127.0.0.1, not localhost.")
    redirect = ask("Redirect URI", default=DEFAULT_CONFIG["redirect_uri"], convert=parse_redirect_uri,
                   use_defaults=use_defaults, provided=passed(args.redirect_uri), option="--redirect-uri")

    if not use_defaults and args.expected_username is None:
        out("The only X account this tool may act for. `auth` and `whoami` later check that you")
        out("are signed in as this handle. You can type it with or without @.")
    username = ask("Your X username", convert=parse_handle, use_defaults=use_defaults,
                   provided=passed(args.expected_username), option="--expected-username")

    if not use_defaults and args.expected_user_id is None:
        out("Optional. Your numeric X user ID. Press Enter to skip; `auth` and `whoami` will")
        out("verify the signed-in account against your username (they do not fill this in).")
        out(f"You can add it later in {friendly_config_path(paths)} after reading it from "
            f"`{tool_command('whoami', paths=paths)}`.")
    user_id = ask("Your numeric X user ID (optional, Enter to skip)", default="",
                  convert=lambda t: parse_user_id(t, allow_empty=True), use_defaults=use_defaults,
                  provided=passed(args.expected_user_id), option="--expected-user-id")

    if not use_defaults and not args.protect and not getattr(args, "no_protect", False):
        out("Protected accounts are never unfollowed, even if they appear on your unfollow list.")
    protected = collect_protected(args, use_defaults)

    if not use_defaults and args.max_unfollow_per_run is None:
        out("Most accounts to unfollow in one `run`. The default is conservative.")
    max_run = ask("max_unfollow_per_run", default=DEFAULT_CONFIG["max_unfollow_per_run"],
                  convert=lambda t: parse_non_negative_int(t, name="max_unfollow_per_run", allow_text=True), use_defaults=use_defaults,
                  provided=passed(args.max_unfollow_per_run), option="--max-unfollow-per-run")
    if not use_defaults and args.daily_unfollow_cap is None:
        out("Most unfollow requests in one local calendar day, across all runs.")
    daily = ask("daily_unfollow_cap", default=DEFAULT_CONFIG["daily_unfollow_cap"],
                convert=lambda t: parse_non_negative_int(t, name="daily_unfollow_cap", allow_text=True), use_defaults=use_defaults,
                provided=passed(args.daily_unfollow_cap), option="--daily-unfollow-cap")

    values = {
        "client_id": client_id,
        "client_secret": secret or "",
        "redirect_uri": redirect,
        "expected_username": username,
        "expected_user_id": user_id,
        "max_unfollow_per_run": max_run,
        "daily_unfollow_cap": daily,
    }
    path_label = friendly_config_path(paths)
    print_init_summary(values, protected, path_label)
    if not ask_yes_no(f"Write {path_label}?", default=True, use_defaults=use_defaults):
        out("Nothing was written.")
        return 1
    text = render_config(template, values, protected)
    write_text_atomic(paths.config, text, mode=0o600)
    cfg = read_config_toml(paths.config)
    out(f"Wrote {paths.config} (mode 600). Client type: "
        f"{'confidential (Basic auth)' if cfg['client_secret'] else 'public (PKCE, client_id in body)'}.")
    out(f"Callback URL to register in your app: {cfg['redirect_uri']}")
    out(f"Expected account: @{cfg['expected_username'] or '?'} (id {cfg['expected_user_id'] or 'not set'})")
    out(f"Protected accounts (never unfollowed): {len(cfg['protected_accounts'])}. Limits, timeouts and protected "
        f"accounts can still be changed in {paths.config.name}.")
    print_init_next_steps(paths)
    return 0


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    """Local HTTP handler that catches X's OAuth redirect."""
    path_expected = "/callback"

    def do_GET(self):  # noqa: N802
        """Capture the callback query string and display a page instructing the user to close the tab."""
        parts = urllib.parse.urlsplit(self.path)
        if parts.path != self.path_expected:
            self.send_response(404)
            self.end_headers()
            return
        self.server.callback_query = parts.query  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"<html><head><title>X Unfollow</title></head><body>"
                         b"<h2>X Unfollow: sign-in received.</h2>"
                         b"<p>You can close this tab and return to the terminal.</p></body></html>")

    def log_message(self, *a):  # do not log the request (it would include the authorization code)
        """Silence request logging so the auth code never lands in logs."""
        pass


def wait_for_callback(redirect_uri: str, timeout: float, on_ready=None) -> str | None:
    """Run the local callback server until X redirects back or the timeout passes."""
    parts = urllib.parse.urlsplit(redirect_uri)
    host, port = parts.hostname or "127.0.0.1", parts.port or 80
    handler = type("H", (_CallbackHandler,), {"path_expected": parts.path or "/"})
    try:
        srv = http.server.HTTPServer((host, port), handler)
    except OSError as e:
        err(f"Could not listen on {host}:{port} ({e}); falling back to pasting the redirect URL.")
        if on_ready:
            on_ready()
        return None
    srv.callback_query = None  # type: ignore[attr-defined]
    srv.timeout = 0.5
    if on_ready:
        on_ready()
    deadline = time.time() + timeout
    try:
        while srv.callback_query is None and time.time() < deadline:  # type: ignore[attr-defined]
            srv.handle_request()
    finally:
        srv.server_close()
    return srv.callback_query  # type: ignore[attr-defined]


def cmd_auth(args, paths: Paths) -> int:
    """Command `auth`: run the OAuth 2.0 PKCE sign-in and save tokens."""
    cfg = load_config(paths)
    if not cfg.get("client_id"):
        raise Stop(f"{paths.config} has no client_id. Run `{tool_command('init', paths=paths)}` first.")
    verifier = make_code_verifier()
    remember_secret(verifier)
    challenge = code_challenge_s256(verifier)
    state = secrets.token_urlsafe(32)
    url = build_authorize_url(cfg, state, challenge)
    out("Opening X's authorization page in your browser. Sign in as "
        f"@{cfg['expected_username']} and approve. If no browser opens, open this URL yourself:\n\n  {url}\n")
    query = None
    if not args.manual:
        def opened():
            """Open the authorization URL in the browser once the callback server is ready."""
            try:
                OPEN_BROWSER(url)
            except Exception as e:  # pragma: no cover - depends on desktop
                err(f"Could not open a browser automatically: {e}")
        timeout = args.timeout if args.timeout is not None else float(cfg["auth_callback_timeout_seconds"])
        query = wait_for_callback(cfg["redirect_uri"], timeout, on_ready=opened)
        if query is None:
            out("No callback received.")
    if query is None:
        pasted = INPUT("Paste the full address of the page X redirected you to (starts with "
                       f"{cfg['redirect_uri']}): ").strip()
        query = pasted
    code = parse_callback(query, state, paths=paths)
    remember_secret(code)
    tok = token_request(cfg, {"grant_type": "authorization_code", "code": code,
                              "redirect_uri": cfg["redirect_uri"], "code_verifier": verifier})
    saved = save_tokens(paths, tok)
    out(f"Signed in. Tokens saved to {paths.tokens} (mode 600). Scopes granted: {saved.get('scope') or '(not reported)'}")
    scope = (saved.get("scope") or "").strip()
    if not scope:
        err("WARNING: X did not report the granted permissions, so follows.write could not be verified. "
            "If unfollows later fail with HTTP 403, a missing follows.write scope is a likely cause.")
    elif "follows.write" not in scope:
        err("WARNING: follows.write was not granted; unfollows will fail. Check the app's permissions.")
    if not saved.get("refresh_token"):
        err("WARNING: no refresh token (offline.access not granted); "
            f"run `{tool_command('auth', paths=paths)}` again in about two hours.")
    out(f"Next:  {tool_command('whoami', paths=paths)}")
    return 0


def cmd_whoami(args, paths: Paths) -> int:
    """Command `whoami`: show the signed-in account and check it matches config."""
    cfg = load_config(paths)
    client = XClient(cfg, paths)
    me = client.me()
    out(f"Signed in as @{me.get('username')} (id {me.get('id')}, name {me.get('name')!r})")
    try:
        verify_identity(cfg, me, paths=paths)
        out("Matches config.toml expected account: OK")
        return 0
    except Stop as e:
        err(str(e))
        return 3


def fmt_item(i: int, it: dict) -> str:
    """Format one queue entry as a fixed-width line for printing."""
    handle = "@" + it["username"] if it.get("username") else "(no handle)"
    return f"{i:>4}. {it['user_id']:>20}  {handle:<17} {it.get('name', '')[:28]:<28}  {it.get('reason', '')[:70]}"


def cmd_build(args, paths: Paths) -> int:
    """Command `build`: create queue.json from the source CSV and any extras."""
    cfg = load_config(paths, required=False)
    source = Path(args.source) if args.source else source_csv_path(cfg, paths.data_dir)
    if not source.exists():
        raise Stop(f"Source CSV not found: {source}")
    queue, stats = build_queue(source, args.extra_ids or [], args.extra_csv or [], cfg=cfg)
    write_json_atomic(paths.queue, queue)
    out(f"Built {paths.queue}")
    out(f"  source: {source}  ({stats['source_rows']} rows)")
    out(f"  skipped: {stats['checked_in_source']} checked in source, {stats['protected_excluded']} protected, "
        f"{stats['not_unfollow_disposition']} not 'unfollow', {stats['bad_id']} bad IDs, {stats['duplicates']} duplicates")
    if stats["extra_added"]:
        out(f"  Extra accounts added explicitly: {stats['extra_added']}")
    out(f"  QUEUE COUNT: {queue['count']}")
    out(f"  QUEUE SHA256: {queue['sha256']}")
    out("  sample:")
    for i, it in enumerate(queue["items"][:5], 1):
        out(fmt_item(i, it))
    out(f"Next:  {tool_command('preview', paths=paths)}")
    return 0


def remaining_items(q: dict, prog: dict, cfg: dict) -> list[dict]:
    """Queue entries not yet done (and never a protected account)."""
    return [it for it in q["items"]
            if it["user_id"] not in prog["done"] and not is_protected(cfg, it["user_id"], it.get("username", ""))]


def cmd_preview(args, paths: Paths) -> int:
    """Command `preview`: list the next accounts that would be unfollowed."""
    cfg = load_config(paths, required=False)
    q = load_queue(paths, cfg)
    prog = load_progress(paths)
    rem = remaining_items(q, prog, cfg)
    out(f"Queue SHA256 {q['sha256']}  |  {q['count']} in queue, {len(rem)} remaining")
    show = rem if args.all else rem[: args.limit]
    for i, it in enumerate(show, 1):
        out(fmt_item(i, it))
    if len(show) < len(rem):
        out(f"... and {len(rem) - len(show)} more (use --all)")
    return 0


def cmd_status(args, paths: Paths) -> int:
    """Command `status`: show queue size, progress and today's usage against the cap."""
    q = read_json(paths.queue)
    prog = load_progress(paths)
    cfg = load_config(paths, required=False)
    cap = int(cfg["daily_unfollow_cap"])
    today_n = requests_today(paths, prog)
    results = read_results(paths)
    if q:
        q = load_queue(paths, cfg)
        rem = remaining_items(q, prog, cfg)
        done_in_q = sum(1 for it in q["items"] if it["user_id"] in prog["done"])
        out(f"Queue: {q['count']} accounts (SHA256 {q['sha256'][:16]}...)")
        out(f"Done: {done_in_q}   Remaining: {len(rem)}")
    else:
        out(f"Queue: not built yet (run `{tool_command('build', paths=paths)}`)")
    out(f"Today ({local_today()}): {today_n} of {cap} daily unfollow cap used")
    out("Protected: " + (", ".join(protected_label(p["user_id"], p["username"]) for p in cfg["protected_accounts"])
                         or "none"))
    out(f"Signed in: {'yes' if paths.tokens.exists() else 'no'}   First test passed: "
        f"{'yes' if any(r.get('status') == 'unfollowed' for r in results) else 'no'}")
    if results:
        out("Last results:")
        for r in results[-5:]:
            out(f"  {r['timestamp_local']}  {r['user_id']:>20}  @{r['username']:<16} {r['status']} (HTTP {r['http']})")
    return 0


def cmd_run(args, paths: Paths) -> int:
    """Command `run`: verify identity, confirm, then unfollow queued accounts within the limits."""
    cfg = load_config(paths, required=args.execute)  # a dry run works before `init`, with the default caps
    q = load_queue(paths, cfg)
    prog = load_progress(paths)
    rem = remaining_items(q, prog, cfg)
    per_run = int(args.max if args.max is not None else cfg["max_unfollow_per_run"])
    cap = int(cfg["daily_unfollow_cap"])
    today_n = requests_today(paths, prog)
    left_today = max(0, cap - today_n)
    n = min((1 if args.first_test else per_run), left_today, len(rem))
    batch = rem[:n]
    dmin = max(MIN_DELAY_FLOOR, float(cfg["delay_min_seconds"]))
    dmax = max(dmin, float(cfg["delay_max_seconds"]))
    mode = "EXECUTE" if args.execute else "DRY RUN (no requests will be sent)"
    out(f"{mode}: {len(batch)} unfollow(s) this run | remaining {len(rem)} | today {today_n}/{cap} | "
        f"per-run unfollow cap {per_run} | delay {dmin:.0f}-{dmax:.0f}s")
    out(f"Queue SHA256 {q['sha256']}")
    for i, it in enumerate(batch, 1):
        out(fmt_item(i, it))
    if not batch:
        if not rem:
            why = "queue finished."
        elif per_run == 0 and not args.first_test:
            why = "the per-run unfollow cap is 0."
        else:
            why = "daily unfollow cap reached; try again tomorrow."
        out("Nothing to do: " + why)
        return 0
    if not args.execute:
        first_ok = any(r.get("status") == "unfollowed" for r in read_results(paths))
        nxt = tool_command("run", "--execute", paths=paths) if first_ok else tool_command(
            "run", "--first-test", "--execute", paths=paths)
        out(f"\nDry run only. To perform the unfollows, run:  {nxt}")
        return 0
    if not args.first_test and not any(
            r.get("status") == "unfollowed" for r in read_results(paths)):
        raise Stop(f"No successful first test yet. Run:  {tool_command('run', '--first-test', '--execute', paths=paths)}")

    client = XClient(cfg, paths)
    me = client.me()
    source_id = verify_identity(cfg, me, paths=paths)
    out(f"Identity check OK: @{me.get('username')} (id {source_id})")
    phrase = f"UNFOLLOW {len(batch)}"
    typed = INPUT(f"Type exactly  {phrase}  to unfollow these {len(batch)} account(s) as @{me.get('username')}: ")
    if typed.strip() != phrase:
        out("Confirmation did not match. Nothing was changed.")
        return 1

    done_now = 0
    try:
        for idx, it in enumerate(batch):
            uid, uname = it["user_id"], it.get("username", "")
            if is_protected(cfg, uid, uname):  # final check before the request
                append_result(paths, uid, uname, "refused_protected", "", "protected_accounts")
                continue
            res = client.unfollow(source_id, uid)
            today = local_today()
            prog["daily_requests"][today] = int(prog["daily_requests"].get(today, 0)) + 1
            d = res.json() if res.body else None
            data = d.get("data") if isinstance(d, dict) else None
            errors = d.get("errors") if isinstance(d, dict) else None
            not_found = res.status == 404 or (isinstance(errors, list) and any(
                isinstance(e, dict) and ("not-found" in str(e.get("type", "")) or "Not Found" in str(e.get("title", "")))
                for e in errors) and not (isinstance(data, dict) and "following" in data))
            if res.status == 200 and isinstance(data, dict) and data.get("following") is False:
                append_result(paths, uid, uname, "unfollowed", 200)
                prog["done"][uid] = "unfollowed"
                save_progress(paths, prog)
                done_now += 1
                out(f"  [{idx + 1}/{len(batch)}] unfollowed @{uname} ({uid})")
            elif not_found:
                append_result(paths, uid, uname, "skipped_not_found", res.status, describe_x_error(res))
                prog["done"][uid] = "skipped_not_found"
                save_progress(paths, prog)
                out(f"  [{idx + 1}/{len(batch)}] skipped @{uname} ({uid}): account not found / unknown user")
            elif res.status == 429:
                append_result(paths, uid, uname, "rate_limited", 429, rate_limit_text(res))
                save_progress(paths, prog)
                raise Stop("Rate limited by X (HTTP 429). Stopping. " + rate_limit_text(res) +
                           " Run again after that time.")
            elif res.status == 403:
                append_result(paths, uid, uname, "error_403", 403, describe_x_error(res))
                save_progress(paths, prog)
                raise Stop(forbidden_help(paths) + "\nX said: " + describe_x_error(res))
            else:
                append_result(paths, uid, uname, f"error_{res.status}", res.status, describe_x_error(res))
                save_progress(paths, prog)
                raise Stop("Unexpected response from X; stopping. X said: " + describe_x_error(res))
            if idx < len(batch) - 1:
                delay = random.uniform(dmin, dmax)
                out(f"     waiting {delay:.0f} s...")
                SLEEP(delay)
    except KeyboardInterrupt:
        save_progress(paths, prog)
        out(f"\nInterrupted. Progress is saved ({done_now} unfollowed this run). Run the same command to resume.")
        return 130
    save_progress(paths, prog)
    rem_after = len(remaining_items(q, prog, cfg))
    out(f"Done: {done_now} unfollowed this run. Remaining in queue: {rem_after}. "
        f"Requests today: {requests_today(paths, prog)}/{cap}.")
    if args.first_test and done_now == 1:
        out("First test passed. Check on x.com that the account is no longer followed, then run:  "
            + tool_command("run", "--execute", paths=paths))
    return 0


# --------------------------------------------------------------------------- CLI
def make_parser() -> argparse.ArgumentParser:
    """Define the command-line interface and map subcommands to cmd_* functions."""
    p = argparse.ArgumentParser(prog="xunfollow.py",
                                description="X Unfollow - unfollow a curated list of X accounts via the official X API v2.")
    p.add_argument("--data-dir", default=os.environ.get("XUNFOLLOW_DATA_DIR", str(TOOL_DIR / "data")),
                   help="folder for config, tokens, queue, progress and results (default: <tool>/data)")
    p.add_argument("--version", action="version", version=f"X Unfollow {VERSION}")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")
    sub.required = True

    s = sub.add_parser("init",
                       help="guided setup: write config.toml in the data directory (press Enter for defaults)",
                       description="Walk through every setting and write config.toml in the data directory. "
                                   "Any option you pass skips that question. "
                                   "--use-defaults accepts defaults for anything not passed and never prompts.")
    s.add_argument("--client-id", help="OAuth 2.0 Client ID from the app's Keys and tokens page")
    s.add_argument("--client-secret",
                   help="Client Secret for a confidential app (Web App / Automated App); not echoed if prompted")
    s.add_argument("--public", action="store_true",
                   help="public client (Native App): no Client Secret")
    s.add_argument("--redirect-uri",
                   help="Callback URI registered on the app (default: http://127.0.0.1:8765/callback)")
    s.add_argument("--expected-username",
                   help="your X username (with or without @); the only account this tool may act for")
    s.add_argument("--expected-user-id",
                   help="your numeric X user ID (optional; auth/whoami can verify it later, they do not fill it in)")
    s.add_argument("--protect", action="append", metavar="USERNAME",
                   help="protect this account (repeatable); skips the protected-account questions")
    s.add_argument("--no-protect", action="store_true",
                   help="protect nobody; skips the protected-account questions")
    s.add_argument("--max-unfollow-per-run", type=cli_non_negative_int("--max-unfollow-per-run"), metavar="N",
                   help="most unfollows in one run (integer of 0 or more; default: 25)")
    s.add_argument("--daily-unfollow-cap", type=cli_non_negative_int("--daily-unfollow-cap"), metavar="N",
                   help="most unfollows per local day (integer of 0 or more; default: 40)")
    s.add_argument("--use-defaults", action="store_true",
                   help="accept defaults for anything not passed; never prompt")
    s.add_argument("--force", action="store_true",
                   help="overwrite an existing config.toml without asking")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("auth", help="sign in with X (OAuth 2.0 PKCE) and save tokens.json (mode 600)")
    s.add_argument("--manual", action="store_true", help="skip the local callback server; paste the URL instead")
    s.add_argument("--timeout", type=cli_non_negative_int("--timeout"),
                   help="seconds to wait for the browser callback (integer of 0 or more; "
                        "default: auth_callback_timeout_seconds, 300)")
    s.set_defaults(func=cmd_auth)

    s = sub.add_parser("whoami", help="show the signed-in X account and check it matches config")
    s.set_defaults(func=cmd_whoami)

    s = sub.add_parser("build", help="build queue.json from the unfollow list (prints count, sample, SHA256)")
    s.add_argument("--source", help="unfollow list CSV (default: source_csv in config.toml, unfollow.csv in the data folder)")
    s.add_argument("--extra-ids", action="append", metavar="ID[,ID...]",
                   help="explicitly add these user IDs (never added otherwise)")
    s.add_argument("--extra-csv", action="append", metavar="FILE",
                   help="explicitly add every row of this CSV (needs a user_id column)")
    s.set_defaults(func=cmd_build)

    s = sub.add_parser("preview", help="show what will be unfollowed")
    s.add_argument("--limit", type=cli_non_negative_int("--limit"), default=30,
                   help="maximum remaining accounts to list (integer of 0 or more; default: 30)")
    s.add_argument("--all", action="store_true", help="list every remaining account")
    s.set_defaults(func=cmd_preview)

    s = sub.add_parser("status", help="done / remaining / today's count")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("run", help="unfollow the next batch (DRY RUN unless --execute)")
    s.add_argument("--execute", action="store_true", help="perform the unfollows (asks you to type UNFOLLOW N)")
    s.add_argument("--first-test", action="store_true", help="exactly one unfollow, to verify that the setup works")
    s.add_argument("--max", type=cli_non_negative_int("--max"),
                   help="per-run unfollow cap (integer of 0 or more; default: max_unfollow_per_run in config.toml, 25)")
    s.set_defaults(func=cmd_run)
    return p


def main(argv=None) -> int:
    """Entry point: parse arguments, run the command and turn Stop into a clean exit."""
    try:
        args = make_parser().parse_args(argv)
    except SystemExit as e:  # --help, --version, or an invalid option
        return 0 if e.code is None else int(e.code)
    paths = Paths(Path(args.data_dir))
    try:
        return args.func(args, paths)
    except Stop as e:
        err("STOPPED: " + str(e))
        return 2
    except KeyboardInterrupt:
        err("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
