#!/usr/bin/env python3
"""
auth.py — icloud-linux one-time authentication bootstrap.

Modes:
  1. Normal (default): triggers Apple's preferred 2FA delivery (push to device)
  2. --force-sms: bypasses push delivery and forces an SMS code to your trusted
     phone number — useful when iOS beta push doesn't show a numeric code
  3. --trust-token <value>: inject a browser trust-token extracted from
     icloud.com DevTools → Application → Cookies → X-APPLE-WEBAUTH-HSA-TRUST
  4. --accept-terms: accept Apple's updated iCloud terms of service

Usage:
  ./icloudctl auth
  ./icloudctl auth --accept-terms
  .venv/bin/python auth.py ~/.config/icloud-linux/config.yaml
  .venv/bin/python auth.py ~/.config/icloud-linux/config.yaml --force-sms
  .venv/bin/python auth.py ~/.config/icloud-linux/config.yaml --trust-token <TOKEN>

iOS 26 beta workaround:
  If Apple is sending a push popup instead of a numeric code, use --force-sms.
  This PUTs directly to /appleauth/auth/verify/phone with mode=sms, bypassing
  the push/trusted-device bridge that iOS 26 beta fails to complete.
"""
import os
import sys
import getpass
import json
import re
import time
import control
from settings import (ControlError, auth_failure, cache_path, credential,
                      load_config, record_auth, save_config)
import requests
from pyicloud import PyiCloudService
from pyicloud.exceptions import PyiCloud2FARequiredException


def get_partition():
    """Detect Apple's account shard to avoid 421 errors."""
    s = requests.Session()
    s.headers.update({
        "Origin": "https://www.icloud.com",
        "Referer": "https://www.icloud.com/",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    })
    try:
        r = s.post("https://setup.icloud.com/setup/ws/1/validate", json={}, timeout=10)
        return r.headers.get("x-apple-user-partition")
    except requests.RequestException:
        return None


def print_auth_diagnostics(api):
    """Print debug info about what auth mode Apple is reporting."""
    print("\n--- Auth diagnostics ---")
    auth_data = getattr(api, '_auth_data', {})
    print(f"  mode (raw):            {auth_data.get('mode', '(not set)')}")
    print(f"  two_factor_delivery:   {getattr(api, 'two_factor_delivery_method', '?')}")
    print(f"  requires_2fa:          {api.requires_2fa}")
    tp = api._trusted_phone_number() if hasattr(api, '_trusted_phone_number') else None
    if tp:
        print(f"  trusted_phone id:      {tp.device_id}")
        print(f"  trusted_phone mode:    {tp.push_mode}")
        print(f"  trusted_phone nonFTEU: {tp.non_fteu}")
    else:
        print("  trusted_phone:         (none found)")
    supports_bridge = api._supports_trusted_device_bridge() if hasattr(api, '_supports_trusted_device_bridge') else '?'
    can_sms = api._can_request_sms_2fa_code() if hasattr(api, '_can_request_sms_2fa_code') else '?'
    print(f"  supports_bridge:       {supports_bridge}")
    print(f"  can_request_sms:       {can_sms}")
    print("------------------------\n")


def do_sms_forced(api):
    """Force SMS delivery regardless of what push_mode Apple reported.

    iOS 26 beta reports push_mode='push' on the trusted phone number, which
    makes _can_request_sms_2fa_code() return False even though the SMS endpoint
    still works.  We call _request_sms_2fa_code() directly to bypass the guard.
    """
    print("\nForcing SMS delivery to your trusted phone number...")
    try:
        sent = api._request_sms_2fa_code()
    except Exception as exc:
        print(f"ERROR triggering SMS: {exc}", file=sys.stderr)
        sys.exit(1)

    if not sent:
        print("Apple declined to send an SMS (no trusted phone number on the account?).", file=sys.stderr)
        sys.exit(1)

    print("SMS sent.  Check your phone for a 6-digit code.")
    code = input("Enter 2FA code: ").strip()

    # _validate_sms_code is the correct path when delivery mode is sms
    try:
        api._validate_sms_code(code)
    except Exception as exc:
        print(f"Code validation failed: {exc}", file=sys.stderr)
        sys.exit(1)

    if not api.is_trusted_session:
        print("Trusting session...")
        api.trust_session()


def do_2fa(api):
    """Standard 2FA: use Apple's preferred method (push or bridge), then accept code."""
    print("\n2FA required.")
    # Try to trigger whichever delivery Apple prefers for this account
    try:
        triggered = api.request_2fa_code()
    except Exception as exc:
        print(f"Warning: could not trigger 2FA delivery: {exc}", file=sys.stderr)
        triggered = False

    method = api.two_factor_delivery_method
    if method == "trusted_device":
        print("A 2FA prompt has been sent to your trusted Apple device.")
        print("Tap Allow on your device, then enter the 6-digit code that appears.")
    elif method == "sms":
        print("A 2FA code has been sent via SMS to your trusted phone number.")
    else:
        print(f"2FA delivery mode: {method}")
        print("Watch your iPhone/iPad for a popup or SMS with a 6-digit code.")
        if not triggered:
            print("\nHINT: If you see a push popup instead of a code, re-run with --force-sms")

    code = input("\nEnter 2FA code: ").strip()
    if not api.validate_2fa_code(code):
        print("Invalid 2FA code.", file=sys.stderr)
        sys.exit(1)
    if not api.is_trusted_session:
        print("Trusting session...")
        api.trust_session()


def main():
    args = sys.argv[1:]
    config_path = os.path.expanduser(
        args[0] if args and not args[0].startswith("--") else "~/.config/icloud-linux/config.yaml"
    )

    force_sms = "--force-sms" in args
    trust_token = None
    if "--trust-token" in args:
        idx = args.index("--trust-token")
        if idx + 1 < len(args):
            trust_token = args[idx + 1]
    debug = "--debug" in args
    accept_terms = "--accept-terms" in args

    cfg = load_config(config_path, migrate=True)
    username = cfg.get("username")
    if not username:
        raise ControlError("missing_apple_id")
    password = credential("lookup", username) or getpass.getpass("Apple ID password: ")
    cookie_dir = os.path.expanduser(
        cfg.get("cookie_dir", "~/.config/icloud-linux/cookies")
    )
    os.makedirs(cookie_dir, exist_ok=True)

    if not password:
        print("Missing Apple ID password.", file=sys.stderr)
        sys.exit(1)

    print("Detecting Apple account partition...")
    partition = get_partition()
    if partition and partition.isdigit():
        endpoint = f"https://p{partition}-setup.icloud.com/setup/ws/1"
        print(f"Partition {partition} → {endpoint}")
    else:
        endpoint = None
        print("Using default endpoint.")

    api = PyiCloudService(
        username, password,
        cookie_directory=cookie_dir,
        accept_terms=accept_terms,
        authenticate=False,
    )
    if endpoint:
        api._setup_endpoint = endpoint

    if trust_token:
        # Browser trust-token mode: inject token and authenticate directly
        print("Trust-token mode: injecting browser session token...")
        api.session.data["trust_token"] = trust_token
        api.authenticate(force_refresh=True)
    else:
        # Standard mode: authenticate and handle 2FA interactively
        try:
            api.authenticate(force_refresh=True)
        except PyiCloud2FARequiredException:
            pass  # requires_2fa check below handles this

    if debug:
        print_auth_diagnostics(api)

    # After authenticate(), requires_2fa may still be True even without exception
    if api.requires_2fa:
        if force_sms:
            do_sms_forced(api)
        else:
            do_2fa(api)

    print(f"\nrequires_2fa:  {api.requires_2fa}")
    print(f"is_trusted:    {api.is_trusted_session}")

    if api.requires_2fa or api.requires_2sa or not api.is_trusted_session:
        print("\nAuthentication incomplete — still requires 2FA.", file=sys.stderr)
        print("If you saw a push popup instead of a numeric code, try:", file=sys.stderr)
        print("  ./icloudctl auth --force-sms", file=sys.stderr)
        sys.exit(1)

    credential("store", username, password)
    cfg.pop("signed_out", None)
    save_config(cfg, config_path)
    record_auth(username, "authenticated")
    print("\nAUTH_OK")
    print(f"Session saved to: {cookie_dir}")

    if hasattr(api, 'data') and api.data and "dsInfo" in api.data:
        print(f"Authenticated as: {api.data['dsInfo'].get('appleId', '?')}")


def check_account(cfg, username):
    previous = cfg.get("username")
    if not username or any(c.isspace() for c in username):
        raise ControlError("invalid_apple_id")
    if previous and previous.casefold() != username.casefold() and (
        cache_path(cfg) / "state.sqlite3"
    ).exists():
        raise ControlError("account_cache_mismatch")


def session_login(username, cookie_dir, password=None, *, use_secret=True):
    """pyicloud checks the persistent session before attempting password login."""
    os.makedirs(cookie_dir, mode=0o700, exist_ok=True)
    partition = get_partition()
    def connect(secret):
        api = PyiCloudService(username, secret, cookie_directory=cookie_dir, authenticate=False)
        if partition and partition.isdigit():
            api._setup_endpoint = f"https://p{partition}-setup.icloud.com/setup/ws/1"
        try:
            api.authenticate()
        except PyiCloud2FARequiredException:
            pass
        return api

    from pyicloud.exceptions import PyiCloudFailedLoginException
    try:
        return connect(password)
    except PyiCloudFailedLoginException:
        if password is not None or not use_secret:
            raise
        stored = credential("lookup", username)
        if not stored:
            raise
        return connect(stored)


def auth_worker(username, password, emit):
    """Keep the live pyicloud challenge (including its websocket) for verify-2fa."""
    cfg = load_config(migrate=True)
    check_account(cfg, username)
    if not password:
        raise ControlError("missing_password")
    cookie_dir = os.path.expanduser(cfg.get("cookie_dir", "~/.config/icloud-linux/cookies"))

    def result(state, error=None):
        record_auth(username, state)
        data = {"ok": not error, "auth_state": state, "apple_id": username}
        if error:
            data["error"] = error
        return data

    def finish():
        if api.requires_2fa or api.requires_2sa or not api.is_trusted_session:
            return result("needs_2fa", "verification_incomplete")
        current = load_config(migrate=True)
        check_account(current, username)
        current.update(username=username, signed_out=False)
        save_config(current)
        stored = bool(credential("store", username, password))
        return dict(result("authenticated"), credential_stored=stored)

    def verify(message):
        if message.get("command") == "cancel":
            return result("signed_out")
        code = message.get("code", "")
        if not re.fullmatch(r"[0-9]{6}", code):
            raise ControlError("invalid_code_format")
        try:
            if not api.validate_2fa_code(code):
                return result("needs_2fa", "invalid_code")
            if not api.is_trusted_session:
                api.trust_session()
            return finish()
        except Exception as exc:
            return result(auth_failure(exc), "verification_failed")

    with control.listener("auth") as sock:
        try:
            api = session_login(username, cookie_dir, password)
            if not api.requires_2fa and not api.requires_2sa:
                emit(finish())
                return
            if not api.requires_2fa:
                emit(result("needs_2fa", "legacy_2sa_required"))
                return
            api.request_2fa_code()
            emit(dict(result("needs_2fa"), delivery=api.two_factor_delivery_method))
        except Exception as exc:
            emit(result(auth_failure(exc), "sign_in_failed"))
            return
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            sock.settimeout(max(0.01, deadline - time.monotonic()))
            try:
                response = control.serve_one(sock, verify)
            except TimeoutError:
                break
            if response.get("error") == "invalid_code_format":
                continue
            # A bridge challenge may be single-use, including on rejection.
            return
        record_auth(username, "expired")


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:2] == ["--worker"]:
        def emit(data):
            print(json.dumps(data), flush=True)
        try:
            auth_worker(sys.argv[2], sys.stdin.readline().rstrip("\r\n"), emit)
        except ControlError as exc:
            emit({"ok": False, "error": str(exc)})
        except Exception:
            emit({"ok": False, "error": "sign_in_failed"})
    else:
        main()
