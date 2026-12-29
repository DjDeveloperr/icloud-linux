"""Machine-readable icloudctl API. Read commands never initialize the driver."""
import argparse
from contextlib import closing
import getpass
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import subprocess
import sys
import uuid

import control
from settings import (CONFIG, STATE, ControlError, atomic_write, cache_path, credential,
                      load_config, mount_path, read_json, record_auth, save_config)

ROOT = Path(__file__).resolve().parent
UNIT = Path.home() / ".config/systemd/user/icloud.service"


def systemd(*args, check=True):
    try:
        response = subprocess.run(["systemctl", "--user", *args], capture_output=True,
                                  timeout=60 if check else 1, text=True)
    except (OSError, subprocess.TimeoutExpired):
        if check:
            raise ControlError("service_unavailable") from None
        return False
    if check and response.returncode:
        raise ControlError("service_command_failed")
    return response.returncode == 0


def mounted(path):
    # Query the kernel mount table without touching an unresponsive FUSE endpoint.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields, _, fs = line.partition(" - ")
        location = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields.split()[4])
        if location == path and fs.split()[0].startswith("fuse"):
            return True
    return False


def config_view(cfg):
    return {
        "apple_id": cfg.get("username") or None,
        "mount_path": mount_path(cfg),
        "selective_exclusions": cfg.get("exclude_paths") or [],
        "offline_pins": cfg.get("offline_pins") or [],
        "battery_saver": bool(cfg.get("battery_saver", False)),
        "autostart_enabled": systemd("is-enabled", "--quiet", "icloud.service", check=False),
    }


def auth_view(cfg):
    saved = read_json(STATE / "auth.json")
    username = cfg.get("username") or None
    if saved.get("auth_state") == "needs_2fa" and control.endpoint("auth").is_socket():
        return saved
    if cfg.get("signed_out") or not username:
        state = "signed_out"
    elif saved.get("apple_id") == username:
        state = saved.get("auth_state", "error")
    else:
        # Legacy cookies alone give no evidence of a still-valid login.
        state = "error"
    return {"apple_id": username, "auth_state": state}


def cache_stats(cfg):
    db = cache_path(cfg) / "state.sqlite3"
    if not db.is_file():
        return {"pending_uploads": 0, "conflicts": [], "cache_bytes": 0}
    with closing(sqlite3.connect(db.absolute().as_uri() + "?mode=ro", uri=True, timeout=0.2)) as conn:
        conn.execute("BEGIN")
        pending, size = conn.execute("""
            SELECT count(*) FILTER (WHERE dirty OR tombstone),
                   coalesce(sum(size) FILTER (WHERE hydrated AND type='file' AND NOT tombstone),0)
            FROM entries
        """).fetchone()
        conflicts = [row[0] for row in conn.execute("""
            SELECT path FROM entries WHERE instr(path,'.local-conflict-') AND NOT tombstone ORDER BY path
        """)]
    return {"pending_uploads": pending, "conflicts": conflicts, "cache_bytes": size}


def status(cfg):
    view = config_view(cfg)
    active = mounted(view["mount_path"])
    health = read_json(STATE / "sync.json")
    quota = read_json(STATE / "quota.json")
    if health.get("apple_id") != view["apple_id"]:
        health = {}
    if quota.get("apple_id") != view["apple_id"]:
        quota = {}
    state = health.get("sync_state", "idle")
    if cfg.get("paused"):
        state = "paused"
    elif state == "syncing" and not active:
        state = "error"
        health["last_error"] = "sync_interrupted"
    try:
        stats = cache_stats(cfg)
    except sqlite3.Error:
        stats = {"pending_uploads": 0, "conflicts": [], "cache_bytes": 0}
        state = "error"
        health["last_error"] = "cache_unavailable"
    return {
        **view, **auth_view(cfg), **stats, "mounted": active, "sync_state": state,
        "last_sync_ts": health.get("last_sync_ts"), "last_error": health.get("last_error"),
        "storage_used_bytes": quota.get("storage_used_bytes"),
        "storage_total_bytes": quota.get("storage_total_bytes"),
    }


def install_unit(path):
    def quote(arg):
        return '"' + str(arg).replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%').replace('$', '$$') + '"'
    Path(path).mkdir(parents=True, exist_ok=True)
    cmd = " ".join(map(quote, (ROOT / ".venv/bin/python", ROOT / "driver.py", "-f", "-c", CONFIG, path)))
    atomic_write(UNIT, f"""[Unit]
Description=iCloud Linux FUSE filesystem (user)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={cmd}
Restart=on-failure
RestartSec=15
TimeoutStopSec=30
UMask=0077
Environment=ICLOUD_LOG_PATH=%h/.local/state/icloud-linux/icloud.log

[Install]
WantedBy=default.target
""")
    atomic_write(CONFIG.parent / "icloud.env",
                 f"ICLOUD_CONFIG={shlex.quote(str(CONFIG))}\nICLOUD_MOUNT={shlex.quote(path)}\n")
    systemd("daemon-reload")


def bool_value(value):
    if value.lower() in ("true", "1", "yes", "on"):
        return True
    if value.lower() in ("false", "0", "no", "off"):
        return False
    raise ControlError("invalid_boolean")


def clean_path(value, *, local=False):
    if not value or any(ord(c) < 32 for c in value) or ".." in value.split("/"):
        raise ControlError("invalid_path")
    if local:
        value = os.path.expanduser(value)
        if not os.path.isabs(value) or os.path.normpath(value) == "/":
            raise ControlError("invalid_mount_path")
    return os.path.normpath("/" + value.lstrip("/"))


def stopped(cfg):
    if mounted(mount_path(cfg)) or systemd("is-active", "--quiet", "icloud.service", check=False):
        raise ControlError("stop_service_first")


def update_config(cfg, args):
    if args.exclude is not None or args.clear_exclusions:
        cfg["exclude_paths"] = list(dict.fromkeys(clean_path(v) for v in args.exclude or []))
    if args.pin or args.unpin:
        pins = dict.fromkeys(cfg.get("offline_pins") or [])
        pins.update(dict.fromkeys(clean_path(v) for v in args.pin))
        for value in args.unpin:
            pins.pop(clean_path(value), None)
        cfg["offline_pins"] = list(pins)
    if args.battery_saver is not None:
        cfg["battery_saver"] = args.battery_saver
    if args.command in ("pause", "resume"):
        cfg["paused"] = args.command == "pause"
    active = mounted(mount_path(cfg))
    if active and not control.endpoint("driver").is_socket():
        raise ControlError("driver_restart_required")
    if args.mount_path is not None or (args.autostart and not UNIT.exists()):
        path = clean_path(args.mount_path if args.mount_path is not None else mount_path(cfg), local=True)
        if path != mount_path(cfg) or not UNIT.exists() or args.command == "setup":
            stopped(cfg)
            if (mounted(path) or Path(path).is_symlink() or
                    (Path(path).exists() and (not Path(path).is_dir() or any(Path(path).iterdir())))):
                raise ControlError("mount_path_in_use")
            install_unit(path)
        cfg["mount_dir"] = path
    if args.autostart is not None:
        systemd("enable" if args.autostart else "disable", "icloud.service")
    stored = save_config(cfg)
    if active or control.endpoint("driver").is_socket():
        try:
            reply = control.request("driver", {"command": "reload"})
        except ControlError:
            if active:
                raise
        else:
            if not reply.get("ok"):
                return reply
    result = {"ok": True, **config_view(cfg), "paused": bool(cfg.get("paused"))}
    if stored is not None:
        result["credential_stored"] = stored
    return result


def sign_in(username):
    # A separate process holds the single-use challenge. No password in argv,
    # environment, config, status, or inter-command files.
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise ControlError("missing_password")
    child = subprocess.Popen(
        [sys.executable, str(ROOT / "auth.py"), "--worker", username],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        start_new_session=True, text=True,
    )
    with child.stdin:
        child.stdin.write(password + "\n")
    with child.stdout:
        line = child.stdout.readline()
    if not line:
        raise ControlError("sign_in_failed")
    return json.loads(line)


def dispatch(args):
    cfg = load_config()
    cmd = args.command
    if cmd == "status":
        return status(cfg)
    if cmd == "auth-status":
        return auth_view(cfg)
    if cmd == "conflicts":
        return {"conflicts": cache_stats(cfg)["conflicts"]}
    if cmd == "config" and args.action == "get":
        return config_view(cfg)
    if cmd == "migrate-credentials":
        return {"ok": True, "credential_stored": save_config(cfg)}
    if cmd in ("config", "pause", "resume", "setup"):
        return update_config(cfg, args)
    if cmd in ("start", "stop", "restart"):
        if cmd != "stop" and (not cfg.get("username") or cfg.get("signed_out")):
            raise ControlError("signed_out")
        systemd(cmd, "icloud.service")
        return {"ok": True, **status(cfg)}
    if cmd in ("sync", "clear-cache"):
        return control.request("driver", {"command": cmd}, args.timeout)
    if cmd == "configure":
        from auth import check_account
        username = args.email or input("Apple ID email: ").strip()
        check_account(cfg, username)
        password = getpass.getpass("Apple ID password: ")
        if not password:
            raise ControlError("missing_password")
        if "password" in cfg:
            save_config(cfg)
        cfg["username"] = username
        stored = bool(credential("store", username, password))
        save_config(cfg)
        return {"ok": True, "credential_stored": stored}
    if cmd == "sign-in":
        if not args.apple_id or any(c.isspace() for c in args.apple_id):
            raise ControlError("invalid_apple_id")
        return sign_in(args.apple_id)
    if cmd == "verify-2fa":
        return control.request("auth", {"command": "verify", "code": args.code}, 120)
    if cmd == "sign-out":
        stopped(cfg)
        if control.endpoint("auth").is_socket():
            control.request("auth", {"command": "cancel"})
        username = cfg.get("username")
        cfg.pop("password", None)
        cfg.update(signed_out=True, cookie_dir=str(CONFIG.parent / ("cookies-" + uuid.uuid4().hex)))
        save_config(cfg)
        record_auth(username, "signed_out")
        return {"ok": True, "auth_state": "signed_out", "apple_id": username,
                "credential_cleared": bool(credential("clear", username))}
    raise ControlError("unknown_command")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ControlError("invalid_arguments")


def parse(argv):
    parser = Parser(prog="icloudctl")
    commands = parser.add_subparsers(dest="command", required=True)
    for cmd in ("status", "auth-status", "conflicts", "start", "stop", "restart",
                "sign-out", "migrate-credentials"):
        commands.add_parser(cmd)
    for cmd in ("sync", "clear-cache"):
        sub = commands.add_parser(cmd)
        sub.add_argument("--timeout", type=int, default=900)
        sub.add_argument("--quiet", action="store_true")
    commands.add_parser("configure").add_argument("email", nargs="?")
    commands.add_parser("sign-in").add_argument("--apple-id", required=True)
    commands.add_parser("verify-2fa").add_argument("--code", required=True)
    config = commands.add_parser("config").add_subparsers(dest="action", required=True)
    config.add_parser("get")
    for sub in (config.add_parser("set"), commands.add_parser("setup"),
                commands.add_parser("pause"), commands.add_parser("resume")):
        sub.add_argument("--mount-path")
        sub.add_argument("--exclude", action="append")
        sub.add_argument("--clear-exclusions", action="store_true")
        sub.add_argument("--pin", action="append", default=[])
        sub.add_argument("--unpin", action="append", default=[])
        sub.add_argument("--battery-saver", type=bool_value)
        sub.add_argument("--autostart", type=bool_value)
    return parser.parse_args([arg for arg in argv if arg != "--json"])


def main(argv):
    os.umask(0o077)
    try:
        args = parse(argv)
        result = dispatch(args)
    except ControlError as exc:
        result = {"ok": False, "error": str(exc)}
    except Exception:
        # Never reflect credentials, config fragments, or Apple responses.
        result = {"ok": False, "error": "operation_failed"}
    if "--json" in argv or "--quiet" not in argv or not result.get("ok", True):
        print(json.dumps(result, allow_nan=False))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
