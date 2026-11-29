# X Unfollow

## Companion Grok Bot

A companion Grok Bot, **X Unfollow** by Spare Cycles Lab, is available at [x.ai/bot/WdgjfVudWQ6mJFSaHHzcK](https://x.ai/bot/WdgjfVudWQ6mJFSaHHzcK). It reads an account's following list with read-only access, evaluates each account against criteria defined by the owner, and classifies the accounts as keep, review, or unfollow, with a reason for each decision. It produces an unfollow CSV that this tool accepts as input, and it guides the owner step by step through creating the required X developer app. The bot never follows, unfollows, or blocks accounts itself; every unfollow is carried out by the owner with this tool.

X Unfollow unfollows a curated list of X accounts through the official X API v2. It does not use browser automation, Selenium, cookies, or scraping. It is a single Python script (`xunfollow.py`) that depends only on the Python standard library.

On 16 April 2026, X's developer changelog ([docs.x.com/changelog](https://docs.x.com/changelog)) stated that "Following, Likes, and Quote-Posts via the API have been removed from all self-serve tiers," effective 20 April 2026. It is not certain from that wording whether the unfollow endpoint remains available to a given account. A first-test run (exactly one unfollow) is the practical verification. If X responds with HTTP 403, the tool stops and explains the refusal.

## Features

- Acts only through the official X API v2 (OAuth 2.0 with PKCE).
- Requires no third-party Python packages.
- Treats `run` as a dry run unless `--execute` is given. An execute run must be confirmed by typing `UNFOLLOW N`, where *N* is the size of the batch.
- Verifies that the signed-in account matches `expected_username` and/or `expected_user_id` in `config.toml` before any unfollow. If neither is set, or if they do not match, the tool aborts and makes no changes.
- Excludes protected accounts listed in `config.toml`. They are omitted by `build`; a queue that contains one is refused by `preview` and `run`; and `run` checks each account again immediately before unfollowing it.
- Builds the queue from rows whose `disposition` is `unfollow`. Rows marked `cleanup_status = checked` are skipped. Other rows are not added unless they are supplied explicitly with `--extra-ids` or `--extra-csv`.
- Enforces a per-run limit and a daily cap (local calendar date), with a random delay between unfollows and a built-in minimum pause of 10 seconds.
- Stops on HTTP 429 (rate limited) and prints when the limit resets; on HTTP 403; on a second HTTP 401 after one token refresh; and on unexpected errors. Accounts that X cannot find (HTTP 404) are recorded as skipped.
- Records every attempt in the append-only file `data/results.csv` and in `data/progress.json`. Interrupting with Ctrl-C is safe; running the same command again resumes from the last recorded progress.
- Stores tokens only in `data/tokens.json` (file mode 600) and never prints them.
- Detects a queue that was edited after `build` by checking a SHA-256 checksum, and refuses to use it until `build` is run again.

## Requirements

- Python 3.11 or later (`python3 --version`). The tool exits with a clear message on older versions (`tomllib` is required).
- No third-party packages; only the Python standard library is used.
- An X developer app with:
  - OAuth 2.0 user authentication;
  - App permissions set to **Read and write**;
  - The scopes `tweet.read users.read follows.write offline.access` (requested at sign-in);
  - Callback URI / Redirect URL exactly `http://127.0.0.1:8765/callback` (use `127.0.0.1`, not `localhost`);
  - A funded developer account with API credits (pay-per-use). Consult X's current pricing documentation for rates.

A Native App (public client) is sufficient and does not use a Client Secret. A Web App or Automated App (confidential client) is also supported and requires a Client Secret.

## Installation

Place the project files in a directory and run the tool from that directory. Nothing is installed system-wide, and no packages need to be installed with `pip`.

```bash
python3 --version    # must report 3.11 or later
./xunfollow.py --help
```

The script's shebang is `#!/usr/bin/env python3`. If `./xunfollow.py` is not executable, run `python3 xunfollow.py` instead. Examples in this document use `./xunfollow.py`.

An offline test suite is included. From the project directory, run `./run_tests.sh`. The tests use a local mock server and do not contact X. Temporary files are written under `./.tmp` and removed afterwards.

### Creating an X developer app

The labels in the X developer console may change; the following is what this tool expects. These steps follow X's documentation on getting access, apps, and OAuth 2.0 Authorization Code Flow with PKCE.

1. Open [https://console.x.com](https://console.x.com) and sign in as the account the tool will act for. Accept the Developer Agreement and complete the developer profile if prompted.
2. Create an app and give it a name and description.
3. In the app's user authentication settings, configure OAuth 2.0:
   - **App permissions:** Read and write.
   - **Type of app:** Native App (public client, no Client Secret) is recommended. Web App or Automated App (confidential client) is also supported.
   - **Callback URI / Redirect URL:** exactly `http://127.0.0.1:8765/callback`.
   - **Website URL:** if the form requires one, use a URL you control.
   - Save the settings.
4. On the app's Keys and tokens page, copy the OAuth 2.0 Client ID. For a confidential app, also copy the Client Secret.
5. Ensure the developer account has API credits available. A negative balance causes requests to fail.

After changing app permissions, run `./xunfollow.py auth` again. Existing tokens retain the permissions that were in effect when they were issued.

## Quick start

All commands are run from the project directory.

```bash
./xunfollow.py init
```

`init` is a guided questionnaire covering the Client ID, app type, callback URI, X username, optional numeric user ID, protected accounts, and limits. Press Enter to accept a default shown in [brackets]. Invalid answers are rejected and the same question is asked again. A summary is then shown (the Client Secret, if any, is hidden) and confirmation is required before `data/config.toml` is written. If that file already exists, `init` asks before overwriting it unless `--force` is passed.

Place the unfollow list at `data/unfollow.csv` (see [Input CSV format](#input-csv-format)), then sign in and verify the account, build the queue, and run a first test:

```bash
./xunfollow.py auth
./xunfollow.py whoami
./xunfollow.py build
./xunfollow.py preview
./xunfollow.py run --first-test --execute
```

`auth` opens X's authorization page in the browser. Approve access as the account configured in `config.toml`. `whoami` should report the signed-in account and `Matches config.toml expected account: OK`. `build` writes `data/queue.json` and prints the account count and a SHA-256 checksum. `preview` lists the next 30 accounts (`--all` prints the full remaining list). `run --first-test --execute` performs exactly one unfollow; type `UNFOLLOW 1` to confirm.

Confirm on x.com that the account is no longer followed. Subsequent execute runs, and progress, are:

```bash
./xunfollow.py run              # dry run: shows the next batch, sends no requests
./xunfollow.py run --execute    # unfollows the next batch, up to the per-run limit; type UNFOLLOW N
./xunfollow.py status           # queue size, remaining accounts, and today's count against the daily cap
```

A successful first test (an `unfollowed` row in `data/results.csv`) is required before a bulk `--execute` run is allowed.

## Command reference

The general form is:

```bash
./xunfollow.py [global options] COMMAND [command options]
```

A command (`init`, `auth`, `whoami`, `build`, `preview`, `status`, or `run`) selects the action. Options beginning with `--` modify that action; some take a value (for example `--source FILE`). Global options, listed below, are placed before the command. For the options of one command, run `./xunfollow.py COMMAND --help`.

```bash
./xunfollow.py build --source my-list.csv      # build the queue from a named CSV
./xunfollow.py run --execute --max 10          # unfollow up to 10 accounts (asks for confirmation)
./xunfollow.py --data-dir ~/xu-data status     # show progress, using a non-default data directory
```

Global options, which may be passed with any command:

| Option | Description |
|---|---|
| `-h`, `--help` | Show help and exit. |
| `--version` | Print `X Unfollow` and the version number, then exit. |
| `--data-dir DIR` | Directory for configuration, tokens, queue, progress, and results. The default is `data/` next to the script. The environment variable `XUNFOLLOW_DATA_DIR` has the same effect. |

### `init`

Guided setup: write `data/config.toml` (file mode 600). Any option that is passed skips the corresponding question.

| Option | Description |
|---|---|
| `--client-id CLIENT_ID` | OAuth 2.0 Client ID from the app's Keys and tokens page. |
| `--client-secret CLIENT_SECRET` | Client Secret for a confidential app (Web App or Automated App). When prompted interactively, input is not echoed. |
| `--public` | Public client (Native App): no Client Secret. |
| `--redirect-uri URI` | Callback URI registered on the app (default: `http://127.0.0.1:8765/callback`). |
| `--expected-username USERNAME` | X username of the only account the tool may act for (with or without `@`). |
| `--expected-user-id ID` | Numeric X user ID (optional). `auth` and `whoami` can verify it; they do not fill it in. |
| `--protect USERNAME` | Protect this account (repeatable). Skips the protected-account questions. |
| `--no-protect` | Protect nobody. Skips the protected-account questions. |
| `--max-unfollow-per-run N` | Maximum unfollows in one run (integer of 0 or more; default: 25). |
| `--daily-unfollow-cap N` | Maximum unfollows per local calendar day (integer of 0 or more; default: 40). |
| `--use-defaults` | Accept defaults for anything not passed; never prompt. `--client-id` and `--expected-username` are required in this mode. |
| `--force` | Overwrite an existing `config.toml` without asking. |

### `auth`

Sign in with X (OAuth 2.0 PKCE) and save `tokens.json` (file mode 600).

| Option | Description |
|---|---|
| `--manual` | Skip the local callback server and paste the redirect URL instead. |
| `--timeout TIMEOUT` | Seconds to wait for the browser callback (integer of 0 or more; default: `auth_callback_timeout_seconds`, 300). |

X's authorization code expires 30 seconds after approval.

### `whoami`

Show the signed-in X account and verify that it matches `[account]` in `config.toml`. No command-specific options.
Exit code 0 means the account matches; exit code 3 means it does not (see [Exit codes](#exit-codes)).

### `build`

Build `queue.json` from the unfollow list. Prints the count, a sample, and a SHA-256 checksum.

| Option | Description |
|---|---|
| `--source SOURCE` | Unfollow list CSV (default: `source_csv` in `config.toml`, which defaults to `unfollow.csv` in the data directory). |
| `--extra-ids ID[,ID...]` | Explicitly add these user IDs to the queue. |
| `--extra-csv FILE` | Explicitly add every row of this CSV (requires a `user_id` column). Rows with `cleanup_status = checked` are still skipped. |

If a protected account is added to `config.toml` after a queue has been built, run `build` again (with the same `--extra-csv` and `--extra-ids` options as before).

### `preview`

Show the accounts that would be unfollowed next.

| Option | Description |
|---|---|
| `--limit N` | Maximum number of remaining accounts to list (integer of 0 or more; default: 30). `0` prints only the summary. |
| `--all` | List every remaining account. |

### `status`

Show the queue size, the number of completed and remaining accounts, today's usage against the daily cap, the protected-account list (or `Protected: none`), whether tokens are present, and whether a first test has succeeded. No command-specific options.

### `run`

Unfollow the next batch. Dry run unless `--execute` is given.

| Option | Description |
|---|---|
| `--execute` | Perform the unfollows. Requires typing `UNFOLLOW N` to confirm, where *N* is the batch size. |
| `--first-test` | Limit the batch to exactly one unfollow, to verify that the setup works. |
| `--max MAX` | Per-run unfollow cap for this invocation (integer of 0 or more; default: `max_unfollow_per_run` in `config.toml`, 25). `0` selects no accounts and exits successfully. |

## Input CSV format

The default source is `data/unfollow.csv`. The file must be UTF-8 (a leading BOM is accepted) and must include a header row.

| Column | Role |
|---|---|
| `user_id` | Required. Numeric X user ID, at most 19 digits. A leading apostrophe, such as spreadsheets often add, is ignored. |
| `disposition` | Only rows whose value is `unfollow` are added from the source file. |
| `cleanup_status` | Rows whose value is `checked` are skipped (in the source file and in `--extra-csv` files). |
| `handle` | Username, with or without a leading `@`. Used for display and for protected-account matching. |
| `name` | Optional display name, stored in the queue. |
| `category`, `reason` | Optional. The queue's reason field uses `category` if present, otherwise the first line of `reason` (truncated to 200 characters). |

An `--extra-csv` file requires a `user_id` column. It does not filter on `disposition`. The username may appear in `handle` or `username`.

Accounts already unfollowed outside this tool can be marked `cleanup_status = checked` and the queue rebuilt. If they remain in the queue, X typically reports that the account is not being followed; the tool records that outcome as done. The request still counts against API usage and the daily cap.

## Configuration

`init` writes `data/config.toml` (file mode 600) from the commented template `config.example.toml`. The file is [TOML](https://toml.io): `#` starts a comment, text values are quoted, and numbers are not. Numeric settings must be unquoted integers of 0 or more (negatives, fractions and booleans are rejected). A missing setting falls back to the default below. An unrecognized key is reported as an unknown setting and ignored.

| Section | Setting | Default | Description |
|---|---|---|---|
| `[app]` | `client_id` | `""` | OAuth 2.0 Client ID. |
| `[app]` | `client_secret` | `""` | Client Secret for a confidential app; leave empty for a Native App. |
| `[app]` | `redirect_uri` | `http://127.0.0.1:8765/callback` | Must match the app's registered Callback URI exactly. |
| `[app]` | `scopes` | `tweet.read users.read follows.write offline.access` | Scopes requested at sign-in. `follows.write` is required to unfollow; `offline.access` issues a refresh token. |
| `[account]` | `expected_username` | `""` | Handle of the only account the tool may act for (without `@`). |
| `[account]` | `expected_user_id` | `""` | Numeric user ID, as a quoted string. Set at least one of `expected_username` or `expected_user_id`. |
| `[limits]` | `max_unfollow_per_run` | `25` | Maximum unfollows in one `run`. |
| `[limits]` | `daily_unfollow_cap` | `40` | Maximum unfollow requests per local calendar day, across all runs. |
| `[limits]` | `delay_min_seconds` | `20` | Lower bound of the random pause between unfollows, in seconds. |
| `[limits]` | `delay_max_seconds` | `40` | Upper bound of the random pause between unfollows, in seconds. |
| `[timeouts]` | `http_timeout_seconds` | `30` | Seconds to wait for X to answer one HTTP request. |
| `[timeouts]` | `auth_callback_timeout_seconds` | `300` | Seconds `auth` waits for browser approval (`--timeout` overrides this). |
| `[timeouts]` | `token_refresh_margin_seconds` | `60` | Refresh the access token when fewer than this many seconds remain. |
| `[files]` | `source_csv` | `unfollow.csv` | Default unfollow list for `build`. A relative path is resolved against the data directory; an absolute path is used as given. |
| `[x_api]` | `api_base` | `https://api.x.com` | API base URL. Change only if X moves the API. |
| `[x_api]` | `authorize_url` | `https://x.com/i/oauth2/authorize` | Authorization URL. Change only if X moves it. |

### Protected accounts

Protected accounts are never unfollowed, even if they appear in an unfollow list, an `--extra-ids` or `--extra-csv` list, or a hand-edited queue. Add one `[[protected_accounts]]` block per account at the end of `config.toml`:

```toml
[[protected_accounts]]
username = "example"
user_id = "123456789"
note = "why this account is retained"

[[protected_accounts]]
username = "someone_else"
user_id = "987654321"
note = "a friend"
```

Supply `user_id` (remains valid if the account is renamed), `username` (without `@`; matched case-insensitively), or both. An account matches if either field matches. The default is an empty list (nothing is protected). In that case the tool still operates, and `status` prints `Protected: none`.

## Data folder and privacy

All user data is stored in a single data directory (default: `data/` next to the script), created with mode 700. The directory can be changed with `--data-dir` or `XUNFOLLOW_DATA_DIR`. If this project is kept in Git, the data directory is excluded from version control.

| File | Purpose |
|---|---|
| `config.toml` | Settings and credentials (mode 600). Do not share or commit this file. |
| `tokens.json` | OAuth access and refresh tokens (mode 600). |
| `unfollow.csv` | Default unfollow list (user-supplied). |
| `queue.json` | Queue produced by `build`. |
| `progress.json` | Per-account progress. |
| `results.csv` | Append-only log of every attempt (`timestamp_local`, `user_id`, `username`, `status`, `http`, `note`). |

`config.example.toml` remains with the tool and is not written into the data directory.

To stop using the tool, revoke the app at [https://x.com/settings/connected_apps](https://x.com/settings/connected_apps) and delete the project directory (or at least the data directory). Nothing is installed elsewhere.

## Rate limits and daily cap

The default limits are 25 unfollows per run and 40 unfollow requests per local calendar day. The default pause between unfollows is a random interval between 20 and 40 seconds. The tool will not pause for less than 10 seconds, regardless of the values in `config.toml`.

These defaults are intentionally conservative. X's terms of service and API policy restrict automated, aggressive, or bulk unfollowing. Review those rules before raising the limits.

If X returns HTTP 429, the tool stops and prints the reset time (or, if X does not provide one, advises waiting about 15 minutes). Run the command again after that time. There is no automatic wait-and-retry.

## Troubleshooting

| Message | Meaning and action |
|---|---|
| `403 ... Read and write ... credits ... self-serve` | X refused the request. Confirm that app permissions are **Read and write** (then run `auth` again) and that the developer account has credits. If X's response mentions access level, product, or enrollment, unfollow via the API may not be available to self-serve accounts. Also check the Developer Console and the account (and email) for a suspension or restriction. |
| `Rate limited ... resets at ...` | The rate limit was reached. Run the command again after the printed time. |
| `IDENTITY MISMATCH` | The app was approved as a different account, or the configured handle or user ID is wrong. Run `auth` again as the expected account, or correct `expected_username` / `expected_user_id` in `config.toml`. |
| `queue.json contains protected account` | An account now listed as protected is already in the queue. Run `build` again, using the same `--extra-csv` and `--extra-ids` options as before. |
| `queue.json was modified after build (SHA256 mismatch)` | The queue file was edited after `build`. Run `build` again. |
| `401 ... after one token refresh` | Sign-in is no longer valid. Run `auth` again. If the problem persists, confirm that the Client ID and Client Secret in `config.toml` are current (regenerating keys invalidates old tokens). |
| `daily unfollow cap reached` | The daily cap has been used. Try again on the next local calendar day. |
| `No successful first test yet` | A bulk `--execute` run requires a prior successful `--first-test --execute`. |
| `Token request failed` | The Client ID (or Client Secret) is wrong, the callback URI does not match exactly, or approval took too long. X's authorization code expires 30 seconds after approval. |
| `config.toml has no expected_username/expected_user_id` | Set at least one of these under `[account]`. The tool will not unfollow until an expected account is configured. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The command completed successfully. |
| `1` | A confirmation was declined (for example a mismatched `UNFOLLOW N` phrase, or declining to write or overwrite `config.toml`). The same code is used if the installed Python is older than 3.11 (the tool prints a message and exits before any command runs). |
| `2` | The command stopped because of an error (invalid input, a missing file, an API error, or an identity mismatch during `run`). |
| `3` | `whoami`: the signed-in account does not match `[account]` in the configuration. |
| `130` | Interrupted with Ctrl-C. |

## Author

Spare Cycles Lab ([sparecycleslab@gmail.com](mailto:sparecycleslab@gmail.com))

[https://x.com/sparecycleslab](https://x.com/sparecycleslab)

## License

This software is licensed under the MIT License. Copyright (c) 2026 Spare Cycles Lab. The full license text is in [LICENSE](LICENSE).

## Disclaimer

This project is not affiliated with, endorsed by, or sponsored by X Corp. Use of the tool is subject to X's terms of service and Developer Agreement, including the API policy. You are solely responsible for your use of this software and for any actions taken on your account.
