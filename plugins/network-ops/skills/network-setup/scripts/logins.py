# ============================================================
# Script:       logins.py
# Purpose:      Log in to many devices at once and do one piece of read-only work on each, with a
#               reason for every device that did not work, and without locking an account: until a
#               password has worked once, only a few logins with it may be refused or under way.
# Usage:        import logins
#               jobs = logins.prepare(devices, creds)      # profile and password for each device
#               for r in logins.run(jobs, work, workers=8): ...
#                 work(conn, job) gets the open connection; what it returns is r["value"]
#               logins.stopped(results)                    # the passwords refused too often
# Dependencies: pyyaml, keyring and netmiko (through lib/devicelogin and lib/credentials).
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        One attempt per device, never a retry, and every connection is closed. `work` runs
#               snapshotfiles.check_command on each command right before sending it. Each result is
#               {device, host, credential, username, status, reason, value, error, stopped}, in the
#               order of the jobs; stopped: the round gave up on that password; error: the exception,
#               for the calling script only, never to be printed as it is. status is ok, login_refused,
#               timed_out, unknown_platform, no_password, failed or not_tried. No reason ever holds a
#               password. limit=1 tries one device at a time until the password has worked once.
# ============================================================
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Optional

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import credentials
import devicelogin
from devicelogin.fortigate_guard import ReadOnlyRefused

WORKERS = 8          # the same as network-snapshot
REFUSED_LIMIT = 3    # refused logins per password before the round stops
CONNECT_TIMEOUT = 12  # seconds; a snapshot waits longer, this is a quick test


@dataclass
class Job:
    """One device to log in to. `problem` is (status, reason) when it can't even be tried."""
    device: dict
    profile: Optional[dict] = None
    password: Optional[str] = field(default=None, repr=False)
    credential: Optional[str] = None
    problem: Optional[tuple] = None


def credential_name(device):
    """The name a device's password is stored under: its 'credential', else its username."""
    name = device.get("credential") or device.get("username")
    return str(name) if name else None


def prepare(devices, creds):
    """A Job for each device (inventory entries with the defaults filled in). `creds` is a
    credentials.Credentials, which looks each password up once."""
    profiles, jobs = {}, []
    for d in devices:
        job = Job(d, credential=credential_name(d))
        jobs.append(job)
        absent = [k for k in ("name", "host", "username") if not d.get(k)]
        if absent:
            job.problem = ("failed", f"the inventory entry has no {', '.join(absent)}")
            continue
        platform = str(d.get("device_type") or "")
        try:
            if platform not in profiles:
                profiles[platform] = devicelogin.load_profile(platform)
            job.profile = profiles[platform]
        except ValueError as e:
            job.problem = ("unknown_platform", str(e) if platform else "the inventory entry has no device_type")
            continue
        try:
            job.password = creds.get(job.credential)
        except credentials.CredentialError as e:
            job.problem = ("no_password", str(e))
    return jobs


def _devices(n):
    return f"{n} device{'' if n == 1 else 's'}"


def _is(error, *names):
    return any(c.__name__ in names for c in type(error).__mro__)


def _line(error, password, last=False):
    """One short printable line of an exception's text, or its type when that is all it is safe to show."""
    lines = [x.strip() for x in str(error).splitlines() if x.strip()]
    text = "".join(c for c in (lines[-1 if last else 0] if lines else "") if c.isprintable())
    if not text or (password and password in str(error)):
        return type(error).__name__
    return text if len(text) <= 400 else text[:400] + "..."


def _why_no_login(error, job):
    """(status, reason) for an exception raised while connecting. Netmiko's exceptions are known by
    name, so nothing here needs it installed."""
    host = job.device["host"]
    if _is(error, "NetmikoAuthenticationException", "AuthenticationException"):
        return "login_refused", f"{host} refused the username or password (credential '{job.credential}')"
    if _is(error, "NetmikoTimeoutException"):
        if "SSHException" in str(error):  # it answered, but SSH could not be agreed (old ciphers, no banner)
            return "failed", f"{host} answered, but SSH could not be set up: {_line(error, job.password, last=True)}"
        return "timed_out", f"no SSH connection to {host}: {_line(error, job.password)}"
    return "failed", _line(error, job.password)


class _Round:
    """The jobs still to do, and per credential how many logins were refused or are under way.
    Every method holds the one lock."""

    def __init__(self, jobs, limit):
        self._changed = threading.Condition()
        self._waiting = [i for i, j in enumerate(jobs) if not j.problem]
        self._jobs, self._limit = jobs, limit
        self._worked, self._refused, self._under_way = set(), {}, {}

    def _may_start(self, cred):
        return cred in self._worked or (
            self._refused.get(cred, 0) + self._under_way.get(cred, 0) < self._limit)

    def _is_stopped(self, cred):
        return cred not in self._worked and self._refused.get(cred, 0) >= self._limit

    def next(self):
        """The next job that may start, waiting for one if need be: its number, and whether to
        log in (False: its password was refused too often). None when there are no more."""
        with self._changed:
            while self._waiting:
                for i in self._waiting:
                    cred = self._jobs[i].credential
                    stopped = self._is_stopped(cred)
                    if stopped or self._may_start(cred):
                        self._waiting.remove(i)
                        if not stopped:
                            self._under_way[cred] = self._under_way.get(cred, 0) + 1
                        return i, not stopped
                self._changed.wait()  # every credential left has logins under way
            return None

    def answered(self, cred, worked=False, refused=False):
        """One login is over: the password worked, was refused, or neither (a timeout)."""
        with self._changed:
            self._under_way[cred] -= 1
            if worked:
                self._worked.add(cred)
            if refused:
                self._refused[cred] = self._refused.get(cred, 0) + 1
            self._changed.notify_all()

    def give_up(self):
        with self._changed:
            self._waiting.clear()
            self._changed.notify_all()

    def is_stopped(self, cred):
        with self._changed:
            return self._is_stopped(cred)


def _one(job, work, state, timeout):
    """(status, reason, value, error) of one login."""
    worked = refused = False
    try:
        params = {**devicelogin.conn_params(job.device, job.profile, job.password),
                  "timeout": timeout, "conn_timeout": timeout}
        conn = devicelogin.connect(job.profile, params)
        worked = True
    except Exception as e:
        status, reason = _why_no_login(e, job)
        refused = status == "login_refused"
        worked = isinstance(e, ReadOnlyRefused)  # the guard looks only after the password was accepted
        return status, reason, None, e
    finally:
        state.answered(job.credential, worked=worked, refused=refused)
    try:
        return "ok", None, work(conn, job), None
    except Exception as e:  # one bad device never stops the round
        return "failed", f"logged in, but then: {_line(e, job.password)}", None, e
    finally:
        try:
            conn.disconnect()
        except Exception:  # already gone
            pass


def run(jobs, work, workers=WORKERS, limit=REFUSED_LIMIT, connect_timeout=CONNECT_TIMEOUT, on_result=None):
    """Log in to every job's device once and call work(conn, job) on it. One result per job.
    on_result(job, status, value, error) is called as each login ends, from the thread that made it, so
    a caller can keep what is done if the run is stopped halfway."""
    jobs, limit = list(jobs), max(1, limit)
    state = _Round(jobs, limit)
    done = [j.problem and (*j.problem, None, None) for j in jobs]

    def worker():
        while True:
            found = state.next()
            if found is None:
                return
            i, log_in = found
            done[i] = _one(jobs[i], work, state, connect_timeout) if log_in else (
                "not_tried", f"{_devices(limit)} refused the login for credential '{jobs[i].credential}' and none "
                "accepted it, so no more were tried: this keeps the account from being locked", None, None)
            if on_result:
                on_result(jobs[i], done[i][0], *done[i][2:])

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        running = [pool.submit(worker) for _ in range(min(max(1, workers), len(jobs)))]
        try:
            for r in running:
                r.result()
        except BaseException:  # Ctrl-C: start no more logins
            state.give_up()
            raise
    return [{"device": str(j.device.get("name")), "host": str(j.device.get("host")), "credential": j.credential,
             "username": j.device.get("username"), "status": status, "reason": reason, "value": value,
             "error": error, "stopped": state.is_stopped(j.credential)}
            for j, (status, reason, value, error) in zip(jobs, done)]


def stopped(results):
    """[{credential, refused_by, not_tried, why}] for each password the round stopped using."""
    out = {}
    for r in results:
        if r["stopped"] and r["status"] in ("login_refused", "not_tried"):
            s = out.setdefault(r["credential"], {"credential": r["credential"], "refused_by": [], "not_tried": []})
            s["refused_by" if r["status"] == "login_refused" else "not_tried"].append(r["device"])
    for s in out.values():
        s["why"] = (f"{_devices(len(s['refused_by']))} refused the login for '{s['credential']}' and none accepted it. "
                    "No more logins were started with it, to keep the account from being locked. Correct the username or "
                    "the stored password before trying again.")
    return list(out.values())
