import os
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

import auth
import settings
from driver import ICloudFS, ICloudSyncEngine, LocalMirror, RemoteSnapshot, SyncState


class Credentials(unittest.TestCase):
    def test_legacy_import_and_atomic_permissions(self):
        with tempfile.TemporaryDirectory() as folder, patch("settings.credential", return_value=True) as store:
            path = Path(folder) / "config.yaml"
            path.write_text("username: a\npassword: secret\ncookie_dir: legacy\n")
            cfg = settings.load_config(path, migrate=True)
            store.assert_called_once_with("store", "a", "secret")
            self.assertEqual(cfg, {"username": "a", "cookie_dir": "legacy"})
            self.assertEqual(yaml.safe_load(path.read_text()), cfg)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_save_without_keyring_never_writes_password(self):
        with tempfile.TemporaryDirectory() as folder, patch("settings.credential", return_value=None):
            path = Path(folder) / "config.yaml"
            self.assertFalse(settings.save_config({"username": "a", "password": "secret"}, path))
            self.assertEqual(yaml.safe_load(path.read_text()), {"username": "a"})

    def test_valid_cookie_does_not_require_secret_service(self):
        with tempfile.TemporaryDirectory() as cookies, patch("auth.credential") as secret, \
                patch("auth.get_partition", return_value=None), patch("auth.PyiCloudService") as service:
            api = auth.session_login("a", cookies)
            service.assert_called_once_with("a", None, cookie_directory=cookies, authenticate=False)
            api.authenticate.assert_called_once_with()
            secret.assert_not_called()

    def test_expired_cookie_falls_back_to_secret_service(self):
        from pyicloud.exceptions import PyiCloudFailedLoginException
        first = Mock()
        first.authenticate.side_effect = PyiCloudFailedLoginException("expired")
        second = Mock()
        with tempfile.TemporaryDirectory() as cookies, patch("auth.credential", return_value="secret"), \
                patch("auth.get_partition", return_value=None), \
                patch("auth.PyiCloudService", side_effect=[first, second]) as service:
            self.assertIs(auth.session_login("a", cookies), second)
            service.assert_called_with("a", "secret", cookie_directory=cookies, authenticate=False)


class Engine(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.mirror = LocalMirror(tmp.name)
        self.state = SyncState(os.path.join(tmp.name, "state.sqlite3"))
        self.addCleanup(self.state.conn.close)
        self.root = Mock()
        self.root.data = {}
        self.root.get_children.return_value = []
        api = SimpleNamespace(drive=SimpleNamespace(root=self.root))
        self.engine = ICloudSyncEngine(api, self.mirror, self.state, Mock(), warmup_mode="lazy")
        self.addCleanup(self.engine.shutdown)

    def add(self, path="/doc", dirty=False, remote="old"):
        self.mirror.write(path, b"local", 0)
        self.state.upsert_entry({"path": path, "parent_path": os.path.dirname(path), "type": "file",
                                 "remote_drivewsid": remote, "remote_etag": "original",
                                 "size": 5, "hydrated": True, "dirty": dirty,
                                 "local_sha256": self.mirror.file_sha256(path)})
        return self.state.get_entry(path)

    def test_failed_upload_preserves_remote_and_local_on_full_cycle(self):
        entry = self.add(dirty=True)
        self.engine._refresh_child_meta = Mock(return_value=entry)
        self.root.upload.side_effect = IOError("offline")
        self.engine._node_from_entry = Mock()
        result = self.engine.run_cycle()
        self.assertFalse(result["ok"])
        self.assertEqual(result["upload_errors"], 1)
        self.assertEqual(result["uploaded"], 0)
        self.assertEqual(result["refresh_errors"], 0)
        self.root.upload.assert_called_once()
        self.engine._node_from_entry.assert_not_called()
        self.assertEqual(entry, self.state.get_entry("/doc"))
        self.assertEqual(self.mirror.read("/doc", 5, 0), b"local")
        self.assertNotIn("last_sync_ts", self.engine.health)
        self.assertEqual(self.engine.health["sync_state"], "error")

    def test_failed_stage_verification_does_not_modify_original(self):
        original = self.add(dirty=True)
        self.engine._refresh_child_meta = Mock(side_effect=[original, {**original, "size": 3,
                                                                   "remote_drivewsid": "new"}])
        self.engine._node_from_entry = Mock()
        self.assertEqual(self.engine.run_cycle()["upload_errors"], 1)
        self.engine._node_from_entry.assert_not_called()
        self.assertTrue(self.state.get_entry("/doc")["dirty"])

    def test_replacement_order_and_identity_verification(self):
        original = self.add(dirty=True)
        staged = {**original, "remote_drivewsid": "new"}
        history = []
        def lookup(parent, name):
            history.append("verify")
            return [original, staged, original, original, staged][history.count("verify") - 1]
        self.root.upload.side_effect = lambda stream: history.append("upload")
        self.engine._refresh_child_meta = lookup
        def node(meta):
            remote = Mock()
            remote.rename.side_effect = lambda name: history.append("rename " + meta["remote_drivewsid"])
            remote.move_to_trash.side_effect = lambda: history.append("trash " + meta["remote_drivewsid"])
            return remote
        self.engine._node_from_entry = node
        self.engine._sync_file(original)
        self.assertEqual(history, ["verify", "upload", "verify", "verify", "rename old", "verify",
                                   "rename new", "verify", "trash old"])
        self.assertFalse(self.state.get_entry("/doc")["dirty"])
        self.assertEqual(self.state.get_entry("/doc")["remote_drivewsid"], "new")

    def test_same_size_wrong_final_identity_never_trashes_previous(self):
        original = self.add(dirty=True)
        staged = {**original, "remote_drivewsid": "new"}
        self.engine._refresh_child_meta = Mock(side_effect=[original, staged, original, original, original, original])
        node = Mock()
        self.engine._node_from_entry = Mock(return_value=node)
        self.assertEqual(self.engine.run_cycle()["upload_errors"], 1)
        node.move_to_trash.assert_not_called()
        node.delete.assert_not_called()
        self.assertTrue(self.state.get_entry("/doc")["dirty"])

    def test_partial_iterator_does_not_apply_or_prune(self):
        def broken():
            yield SimpleNamespace(name="doc", data={"type": "FILE", "drivewsid": "other", "size": 0})
            raise OSError("lost page")
        self.add()
        self.root.get_children.return_value = broken()
        self.engine.health["last_sync_ts"] = 123
        result = self.engine.run_cycle()
        self.assertEqual(result["refresh_errors"], 1)
        self.assertFalse(result["ok"])
        self.assertEqual(self.engine.health["last_sync_ts"], 123)
        self.assertEqual(self.mirror.read("/doc", 5, 0), b"local")
        self.assertEqual(self.state.get_entry("/doc")["remote_drivewsid"], "old")

    def test_failed_child_retains_cache_but_complete_root_can_prune(self):
        self.add("/folder/keep")
        self.add("/gone", remote="gone")
        folder = Mock()
        folder.name = "folder"
        folder.data = {"type": "FOLDER", "drivewsid": "dir"}
        folder.get_children.side_effect = TimeoutError()
        self.root.get_children.return_value = [folder]
        result = self.engine.run_cycle()
        self.assertEqual(result["refreshed"], 1)
        self.assertEqual(result["refresh_errors"], 1)
        self.assertIsNone(self.state.get_entry("/gone"))
        self.assertTrue(self.mirror.exists("/folder/keep"))
        self.assertTrue(self.state.get_entry("/folder/keep"))

    def test_inconsistent_count_and_continuations_retain_cache(self):
        self.add()
        for marker in ({"numberOfItems": 3}, {"hasMore": True}, {"status": "ERROR"}):
            self.root.data = marker
            self.assertFalse(self.engine.run_cycle()["ok"])
            self.assertTrue(self.state.get_entry("/doc"))

    def test_missing_folder_with_pending_descendant_retained(self):
        self.state.upsert_entry({"path": "/dir", "type": "folder", "parent_path": "/",
                                 "remote_drivewsid": "dir"})
        self.add("/dir/local", dirty=True, remote=None)
        self.engine.initial_scan()
        self.assertTrue(self.state.get_entry("/dir/local")["dirty"])
        self.assertTrue(self.mirror.exists("/dir/local"))

    def test_manual_sync_orders_operations_and_serializes(self):
        order = []
        def uploads():
            order.append("upload")
            time.sleep(0.03)
            return 2, 0
        def refresh():
            order.append("refresh")
            return RemoteSnapshot()
        self.engine.sync_dirty_entries = uploads
        self.engine.initial_scan = refresh
        results = []
        threads = [threading.Thread(target=lambda: results.append(self.engine.run_cycle())) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(order, ["upload", "refresh"] * 2)
        self.assertEqual(len(results), 2)
        for result in results:
            self.assertTrue(result["ok"])
            self.assertEqual(result["uploaded"], 2)
            self.assertGreaterEqual(result["finished_ts"], result["started_ts"])
        self.assertEqual(self.engine.health["last_sync_ts"], max(r["finished_ts"] for r in results))

    def test_paused_cycle_performs_no_remote_work(self):
        self.engine.paused = True
        self.assertEqual(self.engine.run_cycle()["error"], "paused")
        self.root.get_children.assert_not_called()

    def test_cache_eviction_only_verified_clean_unpinned(self):
        for path in ("/clean", "/pin/doc", "/dirty", "/doc.local-conflict-123", "/changed", "/local"):
            self.add(path, dirty=path == "/dirty", remote=None if path == "/local" else path)
        self.engine.pins = ["/pin"]
        self.mirror.write("/changed", b"edit!", 0)
        self.assertEqual(self.engine.clear_cache()["evicted"], 1)
        self.assertFalse(self.state.get_entry("/clean")["hydrated"])
        for path in ("/pin/doc", "/dirty", "/doc.local-conflict-123", "/changed", "/local"):
            self.assertTrue(self.state.get_entry(path)["hydrated"])
            self.assertNotEqual(self.mirror.read(path, 5, 0), bytes(5))

    def test_path_prefixes_are_literal_in_sql(self):
        self.add("/a_b/one")
        self.add("/axb/two", remote="two")
        self.state.remove_subtree("/a_b")
        self.assertTrue(self.state.get_entry("/axb/two"))

    def test_pins_override_lazy_but_respect_exclusions(self):
        self.engine.load_policy({"offline_pins": ["/pin"], "exclude_paths": ["/pin/no"]})
        self.assertTrue(self.engine._warmup_allowed("/pin/doc"))
        self.assertFalse(self.engine._warmup_allowed("/pin/no/doc"))
        self.assertFalse(self.engine._warmup_allowed("/else"))

    def test_editor_save_keeps_original_identity_until_verified(self):
        self.add("/doc")
        self.add("/tmp", dirty=True, remote=None)
        self.mirror.write("/tmp", b"edits", 0)
        fs = ICloudFS.__new__(ICloudFS)
        fs.logger = Mock()
        fs.api = self.engine.api
        fs.sync_engine = self.engine
        fs.state = self.state
        fs.mirror = self.mirror
        self.assertEqual(fs.rename("/tmp", "/doc"), 0)
        self.assertEqual(self.mirror.read("/doc", 5, 0), b"edits")
        self.assertIsNone(self.state.get_entry("/tmp"))
        entry = self.state.get_entry("/doc")
        self.assertTrue(entry["dirty"])
        self.assertEqual(entry["remote_drivewsid"], "old")
        self.assertEqual(entry["remote_etag"], "original")
        self.assertFalse(entry["tombstone"])

    def test_conflicting_remote_change_is_not_replaced(self):
        self.add(dirty=True)
        self.root.get_children.return_value = [
            SimpleNamespace(name="doc", data={"drivewsid": "old", "etag": "changed", "size": 4, "type": "FILE"})
        ]
        self.assertEqual(self.engine.run_cycle()["upload_errors"], 1)
        self.root.upload.assert_not_called()
        conflict, = self.state.list_dirty_entries()
        self.assertIn(".local-conflict-", conflict["path"])
        self.assertEqual(self.mirror.read(conflict["path"], 5, 0), b"local")
        self.assertEqual(self.state.get_entry("/doc")["remote_etag"], "changed")

    def test_rename_failure_restores_old_name(self):
        original = self.add(dirty=True)
        staged = {**original, "remote_drivewsid": "new"}
        self.engine._refresh_child_meta = Mock(side_effect=[original, staged, original, original, KeyError()])
        previous = Mock()
        new = Mock()
        new.rename.side_effect = IOError("promotion failed")
        self.engine._node_from_entry = lambda e: new if e["remote_drivewsid"] == "new" else previous
        self.assertFalse(self.engine.run_cycle()["ok"])
        self.assertEqual(previous.rename.call_args.args[0], "doc")
        previous.move_to_trash.assert_not_called()
        self.assertEqual(self.state.get_entry("/doc"), original)

    def test_auth_and_sync_errors_are_independent(self):
        from pyicloud.exceptions import PyiCloudAuthRequiredException, PyiCloudAPIResponseException
        self.engine.auth_callback = Mock()
        self.root.get_children.side_effect = PyiCloudAuthRequiredException("a", Mock())
        self.assertFalse(self.engine.run_cycle()["ok"])
        self.engine.auth_callback.assert_called_with("expired")
        self.root.get_children.side_effect = PyiCloudAPIResponseException("Unable to request PCS access!")
        self.assertFalse(self.engine.run_cycle()["ok"])
        self.engine.auth_callback.assert_called_with("needs_web_approval")
        self.engine.auth_callback.reset_mock()
        self.root.get_children.side_effect = OSError("offline")
        self.assertFalse(self.engine.run_cycle()["ok"])
        self.engine.auth_callback.assert_not_called()

    def test_untracked_files_survive_remote_folder_removal(self):
        self.state.upsert_entry({"path": "/folder", "parent_path": "/", "type": "folder",
                                 "remote_drivewsid": "folder-id"})
        self.mirror.write("/folder/untracked", b"pending", 0)
        self.engine.initial_scan()
        self.assertEqual(self.mirror.read("/folder/untracked", 7, 0), b"pending")
