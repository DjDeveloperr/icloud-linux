"""One JSON request and response per connection, private to the user."""
import contextlib
import fcntl
import json
import os
import socket

from settings import STATE, ControlError


def endpoint(name):
    return STATE / (name + ".sock")


def receive(conn):
    with conn.makefile("rb") as stream:
        return json.loads(stream.readline(8192))


def send(conn, obj):
    conn.sendall(json.dumps(obj).encode() + b"\n")


def request(name, command, timeout=900):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(timeout)
        try:
            conn.connect(str(endpoint(name)))
            send(conn, command)
            return receive(conn)
        except TimeoutError:
            raise ControlError("timeout") from None
        except (OSError, ValueError):
            raise ControlError(name + "_unavailable") from None


@contextlib.contextmanager
def listener(name):
    path = endpoint(name)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.parent.stat().st_uid != os.getuid():
        raise ControlError("unsafe_state_directory")
    path.parent.chmod(0o700)
    with path.with_suffix(".lock").open("a") as lock, socket.socket(socket.AF_UNIX) as sock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ControlError(name + "_busy") from None
        if path.is_socket():
            path.unlink()
        sock.bind(str(path))
        path.chmod(0o600)
        sock.listen(5)
        try:
            yield sock
        finally:
            path.unlink(missing_ok=True)


def serve_one(sock, handler):
    conn, _ = sock.accept()
    with conn:
        conn.settimeout(5)
        try:
            response = handler(receive(conn))
        except ControlError as exc:
            response = {"ok": False, "error": str(exc)}
        except Exception:
            response = {"ok": False, "error": "request_failed"}
        with contextlib.suppress(OSError):
            send(conn, response)
        return response
