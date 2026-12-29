# icloudctl JSON API

Run one command per process. With `--json`, stdout contains a single JSON object.
Parse stdout even on failure. Exit 0 means success, including a pending 2FA challenge.
A nonzero exit returns `{"ok":false,"error":"code"}` and may include command fields.
Treat unknown fields as optional extensions. Read commands have no `ok` field.
Paths in iCloud are absolute within Drive. Times are Unix seconds, including fractions.

## Rust response types

```rust
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AuthState { Authenticated, #[serde(rename = "needs_2fa")] Needs2fa, NeedsWebApproval, SignedOut, Expired, Error }

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SyncState { Idle, Syncing, Paused, Error }

#[derive(Deserialize)]
struct Config {
    apple_id: Option<String>,
    mount_path: String,
    selective_exclusions: Vec<String>,
    offline_pins: Vec<String>,
    battery_saver: bool,
    autostart_enabled: bool,
}

#[derive(Deserialize)]
struct Status {
    #[serde(flatten)]
    config: Config,
    mounted: bool,
    auth_state: AuthState,
    sync_state: SyncState,
    last_sync_ts: Option<f64>,
    last_error: Option<String>,
    pending_uploads: u64,
    conflicts: Vec<String>,
    cache_bytes: u64,
    storage_used_bytes: Option<u64>,
    storage_total_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct SyncResult {
    ok: bool,
    started_ts: f64,
    finished_ts: f64,
    uploaded: u64,
    upload_errors: u64,
    refreshed: u64,
    refresh_errors: u64,
    error: Option<String>,
}
```

## Reads

- `status --json` returns `Status`. Mount presence comes from the kernel mount table. Authentication is the last observed result. A legacy account with no health snapshot reports `error` until the updated driver or auth command checks it. Unknown quota and successful sync time are null. Quota is sampled at authenticated startup.
- `config get --json` returns `Config`. Autostart reflects systemd user unit enablement.
- `conflicts --json` returns `{"conflicts":["/note.local-conflict-..."]}`.
- `auth-status --json` returns `apple_id` and `auth_state`.

These calls work while stopped. They do not mount Drive, call Apple, access the keyring, migrate settings or create a database. `cache_bytes` sums hydrated file sizes. `pending_uploads` includes dirty files, folders and queued deletions. If SQLite is unavailable, status returns `last_error = "cache_unavailable"` and empty cache counters.

## Controls

- `start --json`, `stop --json`, `restart --json` return `ok` and the current status. Poll `mounted` after startup because initialization can continue after systemd accepts the request.
- `config set --mount-path "/home/user/Drive" --exclude /Skip --pin /Docs --unpin /Old --battery-saver true --autostart false --json` returns `ok`, `paused` and the config fields. All options are optional. Repeat `--exclude` to replace the list, or use `--clear-exclusions`. Pins are incremental and respect exclusions and the existing allow-list. Use an empty directory and stop the service before changing the mount path. Changing autostart does not start or stop the service.
- `pause --json` and `resume --json` persist the preference and return the same fields as config set. Pausing serializes behind active sync work. It blocks subsequent sync cycles and background hydration. Battery saver suspends polling and unpinned warmup. Manual sync and reads remain available in battery saver mode.
- `sync --timeout 900 --json` returns `SyncResult` for the requested cycle. `uploaded` counts successful pending operations including deletions. `refreshed` counts discovered objects. Partial folder listings count as errors. Only complete success advances `last_sync_ts`. A client timeout does not cancel a running operation.
- `clear-cache --json` returns `ok`, `evicted` and `freed_bytes`. Only hydrated, checksum-verified, clean, remote-backed files are eligible. Pins, conflicts and excluded files stay local. Background warmup can download evicted contents again.

Sync and eviction require the updated, authenticated driver. A stopped or older driver returns `driver_unavailable`. A live configuration reload requires the new driver socket. Restart the service at a safe time after upgrading. Other errors include `driver_restart_required`, `paused`, `timeout`, `sync_failed`, `authentication_required`, `invalid_path` and `stop_service_first`.

## Authentication

- `sign-in --apple-id user@example.com --json` reads one password line from stdin. Use a pipe. Keep passwords out of arguments and logs. A successful response includes `ok`, `apple_id`, `auth_state` and either `credential_stored` or a pending `delivery` method.
- On `needs_2fa`, send `verify-2fa --code 012345 --json` within five minutes. Preserve leading zeros. The worker keeps the challenge in memory. Request a fresh sign-in after a rejected or expired challenge. On `needs_web_approval`, complete Apple's approval, then retry. Restart a driver that entered offline mode before authenticating.
- `migrate-credentials --json` returns `credential_stored` as true, false or null when there was no password to migrate. False means the app must rely on existing sessions or reauthentication. Passwords are removed from YAML in either case.
- `sign-out --json` requires a stopped service. This local sign-out disconnects the prior cookie directory and attempts to clear the Secret Service entry. It returns `credential_cleared` and `auth_state = "signed_out"`. It preserves disk data and does not revoke the Apple session remotely. The existing cache stays associated with that Apple ID. A different account requires a separate cache.
