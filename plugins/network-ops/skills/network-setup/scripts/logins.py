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

    @property
    def account(self):
        return str(self.device.get("username")), self.credential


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
    """The jobs still to do, and how many logins were refused or are under way. Every method holds the
    one lock. A password is proven per account (username and credential), but refusals are counted per
    username: that is what a device or its AAA server locks, whatever name its password is stored under."""

    def __init__(self, jobs, limit, proven, refused):
        self._changed = threading.Condition()
        self._waiting = [i for i, j in enumerate(jobs) if not j.problem]
        self._jobs, self._limit = jobs, limit
        self._worked, self._refused, self._under_way = set(proven), dict(refused), {}

    def _may_start(self, account):
        user = account[0]
        return account in self._worked or (
            self._refused.get(user, 0) + self._under_way.get(user, 0) < self._limit)

    def _is_stopped(self, account):
        return account not in self._worked and self._refused.get(account[0], 0) >= self._limit

    def next(self):
        """The next job that may start, waiting for one if need be: its number, and whether to
        log in (False: its password was refused too often). None when there are no more."""
        with self._changed:
            while self._waiting:
                for i in self._waiting:
                    account = self._jobs[i].account
                    stopped = self._is_stopped(account)
                    if stopped or self._may_start(account):
                        self._waiting.remove(i)
                        if not stopped:
                            self._under_way[account[0]] = self._under_way.get(account[0], 0) + 1
                        return i, not stopped
                self._changed.wait()  # every account left has logins under way
            return None

    def answered(self, account, worked=False, refused=False):
        """One login is over: the password worked, was refused, or neither (a timeout)."""
        with self._changed:
            self._under_way[account[0]] -= 1
            if worked:
                self._worked.add(account)
            if refused and account not in self._worked:
                self._refused[account[0]] = self._refused.get(account[0], 0) + 1
            self._changed.notify_all()

    def give_up(self):
        with self._changed:
            self._waiting.clear()
            self._changed.notify_all()

    def is_stopped(self, account):
        with self._changed:
            return self._is_stopped(account)


def _one(job, work, state, timeout, attempt):
    """(status, reason, value, error) of one login."""
    worked = refused = False
    try:
        if attempt:
            value = attempt(job)
            worked = True
            return "ok", None, value, None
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
        state.answered(job.account, worked=worked, refused=refused)
    try:
        return "ok", None, work(conn, job), None
    except Exception as e:  # one bad device never stops the round
        return "failed", f"logged in, but then: {_line(e, job.password)}", None, e
    finally:
        try:
            conn.disconnect()
        except Exception:  # already gone
            pass


def run(jobs, work, workers=WORKERS, limit=REFUSED_LIMIT, connect_timeout=CONNECT_TIMEOUT, on_result=None,
        attempt=None, proven=(), refused=None):
    """Log in to every job's device once and call work(conn, job) on it. One result per job.
    on_result(job, status, value, error) is called as each login ends, from the thread that made it, so
    a caller can keep what is done if the run is stopped halfway. attempt(job): makes the login itself and
    returns the value, instead of work, for code that opens its own connection. proven: the accounts
    (Job.account) whose password has just worked. refused: {username: logins already refused just before
    this round}, which count toward the limit."""
    jobs, limit = list(jobs), max(1, limit)
    state = _Round(jobs, limit, proven, refused or {})
    done = [j.problem and (*j.problem, None, None) for j in jobs]

    def worker():
        while True:
            found = state.next()
            if found is None:
                return
            i, log_in = found
            done[i] = _one(jobs[i], work, state, connect_timeout, attempt) if log_in else (
                "not_tried", f"{_devices(limit)} refused the login for '{jobs[i].account[0]}' and none "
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
             "error": error, "stopped": state.is_stopped(j.account)}
            for j, (status, reason, value, error) in zip(jobs, done)]


def stopped(results):
    """[{username, credential, refused_by, not_tried, why}] for each account the round stopped using;
    credential: the names its password is stored under."""
    out = {}
    for r in results:
        if r["stopped"] and r["status"] in ("login_refused", "not_tried"):
            s = out.setdefault(r["username"], {"username": r["username"], "credential": r["credential"],
                                               "refused_by": [], "not_tried": []})
            if r["credential"] not in s["credential"].split(", "):
                s["credential"] += f", {r['credential']}"
            s["refused_by" if r["status"] == "login_refused" else "not_tried"].append(r["device"])
    for s in out.values():
        s["why"] = (f"{_devices(len(s['refused_by'])) if s['refused_by'] else 'Other devices'} refused the login for '{s['username']}' and none accepted it. "
                    "No more logins were started with it, to keep the account from being locked. Correct the username or "
                    "the stored password before trying again.")
    return list(out.values())
