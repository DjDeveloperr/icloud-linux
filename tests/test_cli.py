import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import yaml

import auth
import control
from driver import SyncState

ROOT = Path(__file__).resolve().parents[1]


class CLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.cfg = self.home / ".config/icloud-linux/config.yaml"
        self.state = self.home / ".local/state/icloud-linux"
        self.env = dict(HOME=tmp.name, PATH=f"{tmp.name}:/usr/bin:/bin", LANG="C.UTF-8",
                        DBUS_SESSION_BUS_ADDRESS=f"unix:path={tmp.name}/bus", XDG_RUNTIME_DIR=tmp.name)
        fake = self.home / "systemctl"
        fake.write_text("""#!/bin/sh
case "$2" in
 is-active) exit 3;;
 is-enabled) test -f "$HOME/enabled";;
 enable) touch "$HOME/enabled";;
 disable) rm -f "$HOME/enabled";;
 daemon-reload) exit 0;;
 *) exit 1;;
esac
""")
        fake.chmod(0o700)
        self.cfg.parent.mkdir(parents=True)
        self.cfg.write_text("username: user@example.com\n")
        state_patch = patch("control.STATE", self.state)
        state_patch.start()
        self.addCleanup(state_patch.stop)

    def cli(self, *args, ok=True, stdin=None):
        result = subprocess.run([ROOT / "icloudctl", *args, "--json"], text=True, input=stdin,
                                capture_output=True, timeout=10, env=self.env)
        self.assertEqual(result.returncode, 0 if ok else 1, (result.stdout, result.stderr))
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertNotIn("secret", result.stdout + result.stderr)
        return json.loads(result.stdout)

    def files(self):
        return {path: (path.stat().st_mtime_ns, path.read_bytes() if path.is_file() else None)
                for path in self.home.rglob("*")}

    def test_readonly_legacy_config_and_status(self):
        self.cfg.write_text("username: a\npassword: secret\nexclude_paths: [/Skip]\noffline_pins: [/Docs]\n")
        (self.cfg.parent / "icloud.env").write_text('ICLOUD_MOUNT="/tmp/Fake Drive"\n')
        db = SyncState(str(self.home / ".cache/icloud-linux/state.sqlite3"))
        db.upsert_entry({"path": "/a.local-conflict-123", "parent_path": "/", "type": "file",
                         "dirty": True, "hydrated": True, "size": 9})
        db.conn.close()
        self.state.mkdir(parents=True)
        (self.state / "auth.json").write_text('{"apple_id":"a","auth_state":"authenticated"}')
        (self.state / "sync.json").write_text('{"apple_id":"a","sync_state":"error","last_sync_ts":3.5,"last_error":"sync_failed"}')
        (self.state / "quota.json").write_text('{"apple_id":"a","storage_used_bytes":35,"storage_total_bytes":100}')
        before = self.files()
        config = self.cli("config", "get")
        self.assertEqual(config, {"mount_path": "/tmp/Fake Drive", "apple_id": "a",
                                  "offline_pins": ["/Docs"], "selective_exclusions": ["/Skip"],
                                  "battery_saver": False, "autostart_enabled": False})
        status = self.cli("status")
        self.assertEqual(status, {**config, "mounted": False, "auth_state": "authenticated",
                                  "sync_state": "error", "last_sync_ts": 3.5, "last_error": "sync_failed",
                                  "pending_uploads": 1, "conflicts": ["/a.local-conflict-123"],
                                  "cache_bytes": 9, "storage_used_bytes": 35, "storage_total_bytes": 100})
        self.assertEqual(self.cli("conflicts"), {"conflicts": status["conflicts"]})
        self.assertEqual(self.cli("auth-status")["auth_state"], "authenticated")
        self.assertEqual(before, self.files())

    def test_no_config_no_new_files(self):
        self.cfg.unlink()
        before = self.files()
        status = self.cli("status")
        self.assertFalse(status["mounted"])
        self.assertEqual(status["auth_state"], "signed_out")
        self.assertIsNone(status["last_sync_ts"])
        self.assertIsNone(status["storage_total_bytes"])
        self.assertEqual(self.cli("config", "get")["offline_pins"], [])
        self.assertEqual(before, self.files())

    def test_set_config_updates_service_and_preserves_settings(self):
        self.cfg.write_text("username: a\ncookie_dir: ~/old-cookies\nauto_sync: false\n")
        mount = str(self.home / "My Drive")
        result = self.cli("config", "set", "--mount-path", mount, "--exclude", "/No",
                          "--exclude", "Skip/", "--battery-saver", "true", "--autostart", "on",
                          "--pin", "Docs", "--pin", "/Music")
        self.assertTrue(result["ok"])
        saved = yaml.safe_load(self.cfg.read_text())
        self.assertEqual(saved["cookie_dir"], "~/old-cookies")
        self.assertFalse(saved["auto_sync"])
        self.assertNotIn("password", saved)
        self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o600)
        unit = (self.home / ".config/systemd/user/icloud.service").read_text()
        self.assertIn('"' + mount + '"', unit)
        self.assertNotIn("fusermount", unit)
        self.assertEqual(result["selective_exclusions"], ["/No", "/Skip"])
        self.assertTrue(result["battery_saver"])
        self.assertTrue(result["autostart_enabled"])
        self.cli("config", "set", "--unpin", "/Music", "--clear-exclusions")
        status = self.cli("status")
        self.assertEqual(status["offline_pins"], ["/Docs"])
        self.assertEqual(status["selective_exclusions"], [])
        self.cli("pause")
        self.assertEqual(self.cli("status")["sync_state"], "paused")
        self.cli("resume")
        self.assertEqual(self.cli("status")["sync_state"], "idle")

    def test_invalid_config_values_are_json_errors(self):
        before = self.files()
        for args in (("--mount-path", "relative"), ("--pin", "../other"), ("--battery-saver", "bad")):
            self.assertFalse(self.cli("config", "set", *args, ok=False)["ok"])
        self.assertEqual(self.files(), before)

    def test_old_sync_marker_cannot_produce_false_success(self):
        self.state.mkdir(parents=True)
        marker = self.state / "sync_done"
        marker.write_text("9999999999")
        self.assertEqual(self.cli("sync", ok=False)["error"], "driver_unavailable")
        self.assertEqual(self.cli("clear-cache", ok=False)["error"], "driver_unavailable")
        self.assertEqual(marker.read_text(), "9999999999")

    def test_failed_result_propagates_to_exit_code(self):
        response = {"ok": False, "error": "sync_failed", "upload_errors": 1}
        with control.listener("driver") as sock:
            sock.settimeout(5)
            thread = threading.Thread(target=control.serve_one, args=(sock, lambda req: response))
            thread.start()
            self.assertEqual(self.cli("sync", ok=False), response)
            thread.join(5)
            self.assertFalse(thread.is_alive())

    def test_auth_worker_verifies_same_challenge_without_persisting_password(self):
        api = Mock(requires_2fa=True, requires_2sa=True, is_trusted_session=False,
                   two_factor_delivery_method="trusted_device")
        def verify(code):
            api.requires_2fa = api.requires_2sa = False
            api.is_trusted_session = True
            return code == "012345"
        api.validate_2fa_code.side_effect = verify
        ready = threading.Event()
        emitted = []
        def emit(data):
            emitted.append(data)
            ready.set()
        cfg = {"username": "a", "cookie_dir": str(self.home / "cookies")}
        with patch("auth.session_login", return_value=api), patch("auth.load_config", return_value=cfg), \
                patch("auth.save_config") as save, patch("auth.credential", return_value=True), \
                patch("auth.record_auth"):
            thread = threading.Thread(target=auth.auth_worker, args=("a", "secret", emit), daemon=True)
            thread.start()
            self.assertTrue(ready.wait(3))
            self.assertEqual(emitted[0]["auth_state"], "needs_2fa")
            self.assertEqual(self.cli("verify-2fa", "--code", "012345")["auth_state"], "authenticated")
            thread.join(3)
            self.assertFalse(thread.is_alive())
            api.request_2fa_code.assert_called_once()
            api.validate_2fa_code.assert_called_once_with("012345")
            self.assertNotIn("password", save.call_args.args[0])

    def test_sign_in_empty_input_does_not_contact_apple(self):
        self.assertEqual(self.cli("sign-in", "--apple-id", "a", stdin="", ok=False)["error"], "missing_password")

    def test_local_sign_out_preserves_session_files(self):
        # No configured account, so credential() returns without opening the keyring.
        self.cfg.write_text("cookie_dir: ~/prior\n")
        cookies = self.home / "prior"
        cookies.mkdir()
        session = cookies / "test.session"
        session.write_text("mock")
        result = self.cli("sign-out")
        self.assertEqual(result["auth_state"], "signed_out")
        self.assertEqual(session.read_text(), "mock")
        self.assertNotEqual(yaml.safe_load(self.cfg.read_text())["cookie_dir"], "~/prior")

    def test_scripted_sign_in_and_verify_in_separate_processes(self):
        # sitecustomize runs in the CLI and its auth worker. Replace every external
        # service, including the Apple HTTP client and Linux keyring.
        (self.home / "sitecustomize.py").write_text("""
import sys
from types import ModuleType, SimpleNamespace
requests = sys.modules["requests"] = ModuleType("requests")
requests.Session = lambda: SimpleNamespace(headers={}, post=lambda *a, **kw: SimpleNamespace(headers={}))
apple = sys.modules["pyicloud"] = ModuleType("pyicloud")
errors = sys.modules["pyicloud.exceptions"] = ModuleType("pyicloud.exceptions")
errors.PyiCloud2FARequiredException = type("MFA", (Exception,), {})
errors.PyiCloudFailedLoginException = type("Expired", (Exception,), {})
class Service:
    def __init__(self, user, password, **kwargs):
        assert password == "secret"
        self.requires_2fa = self.requires_2sa = True
        self.is_trusted_session = False
        self.two_factor_delivery_method = "trusted_device"
    def authenticate(self):
        pass
    def request_2fa_code(self):
        self.challenge = "123456"
    def validate_2fa_code(self, code):
        assert code == self.challenge
        self.requires_2fa = self.requires_2sa = False
        self.is_trusted_session = True
        return True
apple.PyiCloudService = Service
import settings
settings.credential = lambda *a: True
""")
        self.env["PYTHONPATH"] = str(self.home) + os.pathsep + str(ROOT)
        result = self.cli("sign-in", "--apple-id", "user@example.com", stdin="secret\n")
        self.assertEqual(result["auth_state"], "needs_2fa")
        self.assertEqual(self.cli("auth-status")["auth_state"], "needs_2fa")
        result = self.cli("verify-2fa", "--code", "123456")
        self.assertEqual(result["auth_state"], "authenticated")
        self.assertEqual(self.cli("auth-status")["auth_state"], "authenticated")
        self.assertNotIn("secret", self.cfg.read_text())
        self.assertNotIn("password", self.cfg.read_text())

    def test_validate_all_paths_before_changing_service(self):
        before = self.files()
        self.cli("config", "set", "--mount-path", str(self.home / "Drive"), "--autostart", "true",
                 "--pin", "../bad", ok=False)
        self.assertEqual(self.files(), before)
