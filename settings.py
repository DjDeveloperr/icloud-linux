"""Local settings, Secret Service credentials and atomic state snapshots."""
import json
import logging
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

import yaml

CONFIG = Path.home() / ".config/icloud-linux/config.yaml"
STATE = Path.home() / ".local/state/icloud-linux"
SERVICE = "icloud-linux"


class ControlError(Exception):
    """Only constant, public error codes may be passed to the CLI."""


def atomic_write(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def read_json(path):
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def write_json(path, data):
    atomic_write(path, json.dumps(data) + "\n")


def credential(action, username, password=None):
    """Never select a generic keyring backend (some store plaintext)."""
    if not username:
        return None
    try:
        try:
            import secretstorage  # ensure the backend's dependency exists
            from keyring.backends.SecretService import Keyring
            from keyring.errors import PasswordDeleteError
        except ImportError:
            command = ["secret-tool", action]
            if action == "store":
                command.append("--label=iCloud Linux")
            response = subprocess.run(
                command + ["service", SERVICE, "username", username],
                input=password, text=True, capture_output=True, timeout=15, check=True,
            )
            return response.stdout.removesuffix("\n") if action == "lookup" else True
        ring = Keyring()
        if action == "lookup":
            return ring.get_password(SERVICE, username)
        if action == "store":
            ring.set_password(SERVICE, username, password)
        elif action == "clear":
            try:
                ring.delete_password(SERVICE, username)
            except PasswordDeleteError:
                pass
        return True
    except Exception:
        logging.getLogger("icloud").warning(
            "Secret Service unavailable. Existing sessions remain usable. "
            "Use icloudctl sign-in if authentication is required."
        )
        return None


def load_config(path=CONFIG, *, migrate=False):
    path = Path(path)
    try:
        cfg = yaml.safe_load(path.read_text()) or {}
    except FileNotFoundError:
        return {}
    except yaml.YAMLError:
        raise ControlError("invalid_config") from None
    if not isinstance(cfg, dict):
        raise ControlError("invalid_config")
    if migrate and "password" in cfg:
        save_config(cfg, path)
    return cfg


def save_config(cfg, path=CONFIG):
    legacy = cfg.pop("password", None)
    stored = None
    if legacy and legacy != "your_apple_id_password":
        stored = bool(credential("store", cfg.get("username"), str(legacy)))
    atomic_write(path, yaml.safe_dump(cfg, sort_keys=False))
    return stored


def mount_path(cfg):
    mount = cfg.get("mount_dir") or cfg.get("mount_path")
    if not mount:
        try:
            for line in (CONFIG.parent / "icloud.env").read_text().splitlines():
                if line.startswith("ICLOUD_MOUNT="):
                    mount = shlex.split(line.split("=", 1)[1])[0]
        except (FileNotFoundError, IndexError, ValueError):
            pass
    return os.path.abspath(os.path.expanduser(mount or "~/iCloud"))


def cache_path(cfg):
    return Path(cfg.get("cache_dir", "~/.cache/icloud-linux")).expanduser()


def record_auth(username, state):
    write_json(STATE / "auth.json", {"apple_id": username, "auth_state": state})


def auth_failure(exc):
    from pyicloud import exceptions as errors
    if isinstance(exc, (errors.PyiCloud2FARequiredException, errors.PyiCloud2SARequiredException)):
        return "needs_2fa"
    if isinstance(exc, errors.PyiCloudAcceptTermsException) or "PCS access" in str(exc):
        return "needs_web_approval"
    if isinstance(exc, (errors.PyiCloudAuthRequiredException, errors.PyiCloudFailedLoginException)) or (
        getattr(exc, "code", None) in (401, 403, 421, 450)
    ):
        return "expired"
    return "error"
