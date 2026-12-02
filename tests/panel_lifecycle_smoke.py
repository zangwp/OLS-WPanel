"""Exercise the v2.2.8 watchdog handoff and the authenticated restore on a fresh CI VM."""

import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone


BINARY = Path("/usr/local/bin/ols-wpanel")
UNIT = Path("/etc/systemd/system/ols-wpanel.service")
CRON = Path("/etc/cron.d/ols_wpanel_cron")
OLD_VERSION = "v2.2.8"
NEW_VERSION = "v2.2.9"
BASE_URL = "https://127.0.0.1:18443"
PANEL_URL = BASE_URL + "/lifecycle-smoke"
MARKER = "ci_lifecycle_smoke"


def run(*args, check=True, **kwargs):
    return subprocess.run(args, check=check, timeout=90, **kwargs)


def wait_for(description, check, seconds=55):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if result := check():
                return result
        except (OSError, urllib.error.URLError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError(f"Timed out waiting for {description}")


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def download_old_panel(directory):
    base = f"https://github.com/zangwp/OLS-WPanel/releases/download/{OLD_VERSION}"
    name = "ols-wpanel-linux-amd64"
    for filename in (name, name + ".sha256", name + ".sha256.sig"):
        run("curl", "--fail", "--silent", "--show-error", "--location", "--max-time", "75",
            "--output", directory / filename, f"{base}/{filename}")
    public_key = directory / "release.pem"
    key = re.search(r"RELEASE_PUBLIC_KEY_PEM='([^']+)'", Path("install.sh").read_text(encoding="utf-8"))
    public_key.write_text(key.group(1) + "\n")
    run("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", public_key, "-rawin", "-in",
        directory / (name + ".sha256"), "-sigfile", directory / (name + ".sha256.sig"))
    run("sha256sum", "--check", "--strict", name + ".sha256", cwd=directory)
    return directory / name


def configure(directory, password):
    cert = directory / "panel.pem"
    key = directory / "panel.key"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", key, "-out", cert, capture_output=True)
    password_hash = run("php", "-n", "-r", 'echo password_hash(trim(stream_get_contents(STDIN)), PASSWORD_BCRYPT);',
                        input=password, text=True, capture_output=True).stdout
    admin = {"username": "ci-operator", "password_hash": password_hash}
    config = {
        "panel": {"port": 18888, "tls_port": 18443, "random_suffix": "lifecycle-smoke",
                  "tls_cert_path": str(cert), "tls_key_path": str(key), "data_dir": str(directory),
                  "backup_dir": str(directory / "backups"), "log_dir": str(directory / "logs")},
        "sqlite": {"path": str(directory / "panel.db")},
        "mariadb": {"root_password": secrets.token_hex(24)},
        "admin": admin,
        "basic_auth": admin,
        "paths": {"cron_file": str(CRON), "www_root": str(directory / "sites"),
                  "www_logs": str(directory / "site-logs")},
        "security": {"basic_auth_enabled": True, "max_login_attempts": 5,
                     "attempt_window_minutes": 5, "ban_duration_hours": 24, "core_ports": [22, 18443]},
        "systemd": {"service_name": "ols-wpanel", "service_path": str(UNIT), "binary_path": str(BINARY)},
    }
    for name in ("backups", "logs", "sites", "site-logs"):
        (directory / name).mkdir(mode=0o700)
    config_path = directory / "config.json"
    config_path.write_text(json.dumps(config))
    config_path.chmod(0o600)
    with UNIT.open("x") as file:
        file.write(f"[Unit]\nStartLimitIntervalSec=0\n[Service]\nType=simple\n"
                   f"WorkingDirectory={directory}\nExecStart={BINARY} --config={config_path}\n"
                   "Restart=always\nRestartSec=2\nTimeoutStopSec=25\n")
    run("systemctl", "daemon-reload")
    return config_path, ssl.create_default_context(cafile=str(cert))


def login(tls, password):
    cookies = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                        urllib.request.HTTPSHandler(context=tls),
                                        urllib.request.HTTPCookieProcessor(cookies))
    basic = base64.b64encode(f"ci-operator:{password}".encode()).decode()

    def request(route, data=None):
        headers = {"Authorization": "Basic " + basic}
        if data is not None:
            headers["Content-Type"] = "application/json"
            headers["X-CSRF-Token"] = next(cookie.value for cookie in cookies if cookie.name == "csrf_token")
            data = json.dumps(data).encode()
        req = urllib.request.Request(PANEL_URL + "/api" + route, data=data, headers=headers)
        with opener.open(req, timeout=8) as response:
            body = json.load(response)
        if not body.get("success"):
            raise RuntimeError(f"Panel request failed: {route}")
        return body.get("data")

    request("/auth/csrf-token")
    request("/auth/login", {"username": "ci-operator", "password": password})
    return request


def database_marker(path, value=None):
    with sqlite3.connect(path, timeout=10) as db:
        if value is None:
            return db.execute("SELECT svalue FROM security_settings WHERE skey=?", (MARKER,)).fetchone()[0]
        db.execute("INSERT OR REPLACE INTO security_settings(skey,svalue,description) VALUES(?,?,'CI fixture')",
                   (MARKER, value))


def request_restore(api, backup):
    request_id = secrets.token_hex(16)
    try:
        api("/settings/db-backup/restore", {"filename": backup.name, "request_id": request_id})
    except urllib.error.HTTPError as error:
        if error.code < 500:
            raise
    except OSError:
        pass  # systemd can stop the panel before the POST response arrives.
    return request_id


def replace_binary(source):
    temporary = BINARY.with_suffix(".lifecycle-stage")
    shutil.copyfile(source, temporary)
    temporary.chmod(0o755)
    temporary.replace(BINARY)


def interrupt_authorized_restore(directory, config, tls, api, backup):
    # Hold systemctl start after the real daemon opens /healthz. Acquire a
    # SQLite writer so the restored daemon's admin seed waits while we pause
    # the real transient worker, after it grants startup and before commit.
    hold = directory / "hold-start"
    hold.touch()
    original_unit = UNIT.read_text()
    UNIT.write_text(original_unit + f"ExecStartPost=/usr/bin/timeout 50 /bin/sh -c 'while test -e {hold}; do sleep 0.1; done'\n")
    run("systemctl", "daemon-reload")
    fixture = backup.with_name("panel_worker_interrupt.db")
    shutil.copyfile(backup, fixture)
    fixture.chmod(0o600)
    with sqlite3.connect(fixture) as db:
        db.execute("DELETE FROM admin_users")
    live = directory / "panel.db"
    database_marker(live, "before-worker-interrupt")
    status_file = directory / "panel-db-restore-status.json"
    worker = None
    try:
        request_id = request_restore(api, fixture)

        def pending():
            status = json.loads(status_file.read_text())
            return status if status.get("request_id") == request_id and status.get("status") == "running" else None

        current = wait_for("independent restore worker", pending)
        plan_file = directory / ("panel-db-restore-" + current["id"] + ".json")
        worker = "ols-wpanel-db-restore-" + current["id"] + ".service"

        def candidate_in_start_post():
            state = run("systemctl", "show", "ols-wpanel", "-p", "SubState", "--value", capture_output=True, text=True)
            if state.stdout.strip() != "start-post":
                return False
            with urllib.request.urlopen(BASE_URL + "/healthz", context=tls, timeout=3) as response:
                return json.load(response).get("ok")

        wait_for("restored candidate serving maintenance health", candidate_in_start_post)
        with sqlite3.connect(live, timeout=5) as lock:
            lock.execute("BEGIN IMMEDIATE")
            if lock.execute("SELECT COUNT(*) FROM admin_users").fetchone()[0] != 0:
                raise RuntimeError("Interrupted restore did not load the empty-admin fixture")
            worker_pid = int(run("systemctl", "show", worker, "-p", "MainPID", "--value", capture_output=True, text=True).stdout)
            if worker_pid <= 1:
                raise RuntimeError("Could not identify the restore worker")
            hold.unlink()
            wait_for("worker grants startup", lambda: json.loads(plan_file.read_text()).get("startup_authorized"), seconds=15)
            os.kill(worker_pid, signal.SIGSTOP)

        def initialized():
            with urllib.request.urlopen(BASE_URL + "/readyz", context=tls, timeout=3) as response:
                return json.load(response).get("ok")

        wait_for("initialized candidate while worker has not committed", initialized)
        try:
            api("/auth/csrf-token")
        except urllib.error.HTTPError as err:
            if err.code != 503:
                raise
        else:
            raise RuntimeError("Ordinary HTTP opened before the restore worker committed")
        invocation = run("systemctl", "show", "ols-wpanel", "-p", "InvocationID", "--value", capture_output=True, text=True).stdout.strip()
        os.kill(worker_pid, signal.SIGKILL)
        wait_for("dead restore worker recorded", lambda: json.loads(status_file.read_text()).get("status") == "failed")
        wait_for("unaccepted panel stopped", lambda: run("systemctl", "is-active", "ols-wpanel", capture_output=True, text=True,
                                                        check=False).stdout.strip() == "inactive")
        messages = run("journalctl", "_SYSTEMD_INVOCATION_ID=" + invocation, "--no-pager", "-o", "cat", capture_output=True, text=True).stdout
        if "数据库恢复验收终止" not in messages or "任务队列初始化完成" in messages:
            raise RuntimeError("Candidate ran background workers or did not shut down after worker loss")
        plan = json.loads(plan_file.read_text())
        if database_marker(plan["safe_backup"]) != "before-worker-interrupt" or database_marker(plan["backup_path"]) != "pre-update":
            raise RuntimeError("Lost restore recovery copies after worker interruption")
        blocked = run(BINARY, "--config", config, "--run-scheduled-cron", "999", capture_output=True, text=True, check=False)
        if blocked.returncode == 0 or "面板数据库操作无法开始" not in blocked.stderr:
            raise RuntimeError("CLI writer passed the interrupted restore plan")
        # Simulate the documented manual acknowledgement after checking the
        # restored DB and its safety copy; continue the remaining CI cases.
        plan_file.rename(directory / "ci-reviewed-restore.json")
        status_file.rename(directory / "ci-reviewed-status.json")
    finally:
        hold.unlink(missing_ok=True)
        if worker:
            run("systemctl", "kill", "--signal=SIGKILL", worker, check=False, capture_output=True)
        UNIT.write_text(original_unit)
        run("systemctl", "daemon-reload")
    run("systemctl", "start", "ols-wpanel")
    print("Verified interrupted real restore worker stops the candidate before background work", flush=True)


def watchdog_transition(config, replacement, backup, name, database_backup=None):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S.%f") + "000"
    saved = Path(f"{BINARY}.bak.{OLD_VERSION}.{stamp}")
    shutil.copyfile(backup, saved)
    saved.chmod(0o755)
    plan = config.with_name("update_rollback.json")
    ready = plan.with_suffix(".json.ready")
    plan.write_text(json.dumps({
        "current_version": OLD_VERSION, "target_version": NEW_VERSION,
        "backup_binary": str(saved), "backup_sha256": sha256(saved),
        "backup_db": str(database_backup) if database_backup else "",
        "plan_path": str(plan), "ready_path": str(ready), "ready_nonce": secrets.token_hex(32),
        "config_path": str(config), "health_url": BASE_URL + "/healthz",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "trigger": "manual",
    }))
    plan.chmod(0o600)
    run("systemctl", "stop", "ols-wpanel")
    replace_binary(replacement)
    watchdog = "ols-lifecycle-watchdog-" + name
    try:
        run("systemd-run", "--quiet", "--unit", watchdog, "--property", "Type=exec",
            saved, "--config", config, "--update-watchdog", plan)
        wait_for("old watchdog ready", ready.is_file, seconds=15)
        run("systemctl", "start", "ols-wpanel", check=False)
        wait_for(f"watchdog {name} completes", lambda: not plan.exists(), seconds=130)
    finally:
        run("journalctl", "-u", watchdog, "--no-pager", "-n", "24", check=False)
        run("systemctl", "stop", watchdog, check=False)
        saved.unlink(missing_ok=True)


def exercise(directory, candidate):
    old = download_old_panel(directory)
    password = secrets.token_hex(20)
    config, tls = configure(directory, password)
    db_path = directory / "panel.db"

    def health(version):
        with urllib.request.urlopen(BASE_URL + "/healthz", context=tls, timeout=4) as response:
            payload = json.load(response)
        return payload.get("ok") and payload.get("version") == version

    replace_binary(old)
    run("systemctl", "start", "ols-wpanel")
    wait_for("v2.2.8 panel", lambda: health(OLD_VERSION))
    wait_for("v2.2.8 authenticated API", lambda: login(tls, password)("/settings/db-backup") is not None)

    database_marker(db_path, "pre-update")
    old_api = login(tls, password)
    old_api("/settings/db-backup", {})
    paths = list((directory / "backups" / "panel-db").glob("panel_*.db"))
    backup = next(iter(paths))
    database_marker(db_path, "candidate-state")
    watchdog_transition(config, Path("/bin/false"), old, "rollback", backup)
    wait_for("v2.2.8 after rollback", lambda: health(OLD_VERSION))
    if sha256(BINARY) != sha256(old):
        raise RuntimeError("The old watchdog did not restore the installed binary")
    # The v2.2.8 watchdog replaces SQLite only if its core schema is unreadable.
    # This transition has no new schema migration and keeps the valid database.
    if database_marker(db_path) != "candidate-state":
        raise RuntimeError("The v2.2.8 watchdog did not preserve the compatible database")
    print("Verified systemd binary rollback with the v2.2.8 watchdog and a compatible database", flush=True)

    watchdog_transition(config, candidate, old, "accept")
    wait_for("candidate panel health", lambda: health(NEW_VERSION))
    request = wait_for("candidate login", lambda: login(tls, password))
    print("Verified candidate start from v2.2.8 and authenticated login after acceptance", flush=True)

    database_marker(db_path, "before-restore")
    request_id = request_restore(request, backup)

    status_path = directory / "panel-db-restore-status.json"

    def completed_restore():
        status = json.loads(status_path.read_text())
        if status.get("status") in {"failed", "rolled_back"}:
            raise RuntimeError(f"Restore worker failed: {status.get('message')}")
        return status.get("status") == "success" and status.get("request_id") == request_id

    wait_for("restore worker completes", completed_restore, seconds=90)
    restored = wait_for("authenticated login after restore", lambda: login(tls, password))
    status = restored("/settings/db-backup/restore-status")
    if status.get("request_id") != request_id or status.get("status") != "success" or database_marker(db_path) != "pre-update":
        raise RuntimeError("The restored database or authenticated restore result did not match")
    print("Verified real database restore, request status and login after systemd restart", flush=True)
    interrupt_authorized_restore(directory, config, tls, restored, backup)
    restored = wait_for("login after reviewed interrupted restore", lambda: login(tls, password))

    # This backup passes maintenance health and fails only when normal startup
    # processes its deferred host hook. Disable restarts on the disposable unit
    # so the worker observes a definite process exit after that failure.
    failing = backup.with_name("panel_deferred_failure.db")
    shutil.copyfile(backup, failing)
    failing.chmod(0o600)
    with sqlite3.connect(failing) as db:
        db.execute("CREATE TABLE IF NOT EXISTS pending_upgrade_hooks(version TEXT PRIMARY KEY)")
        db.execute("INSERT INTO pending_upgrade_hooks VALUES ('ci-unavailable-hook')")
    UNIT.write_text(UNIT.read_text().replace("Restart=always", "Restart=no"))
    run("systemctl", "daemon-reload")
    database_marker(db_path, "before-failed-restore")
    failed_id = request_restore(restored, failing)

    def failed_restore():
        status = json.loads(status_path.read_text())
        if status.get("request_id") != failed_id or status.get("status") == "running":
            return None
        if status.get("status") != "failed":
            raise RuntimeError("The worker accepted the backup before normal startup completed")
        return status

    failed = wait_for("deferred startup error and retained recovery evidence", failed_restore, seconds=90)
    plan = json.loads((directory / ("panel-db-restore-" + failed["id"] + ".json")).read_text())
    if (not plan.get("verify_startup") or database_marker(db_path) != "pre-update" or
            database_marker(plan["safe_backup"]) != "before-failed-restore" or
            run("systemctl", "is-active", "--quiet", "ols-wpanel", check=False).returncode == 0):
        raise RuntimeError("Late startup failure did not preserve a stopped panel and its safety backup")
    print("Verified a deferred startup failure does not publish a successful restore", flush=True)


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.geteuid() != 0:
        raise SystemExit("Run only on a fresh GitHub-hosted Linux VM as root")
    if any(os.path.lexists(path) for path in (BINARY, UNIT, CRON, BINARY.with_suffix(".lifecycle-stage"))):
        raise SystemExit("An existing panel was found; refusing to use this host")
    candidate = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="panel-lifecycle-") as temporary:
        try:
            exercise(Path(temporary), candidate)
        except Exception:
            run("journalctl", "-u", "ols-wpanel", "--no-pager", "-n", "70", check=False)
            raise
        finally:
            run("systemctl", "stop", "ols-wpanel", check=False)
            for path in (BINARY, UNIT, CRON, BINARY.with_suffix(".lifecycle-stage")):
                path.unlink(missing_ok=True)
            run("systemctl", "daemon-reload", check=False)


if __name__ == "__main__":
    main()
