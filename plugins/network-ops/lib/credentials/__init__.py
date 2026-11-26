# ============================================================
# Package:      credentials
# Purpose:      The one place a network-ops skill gets a device password or API key. For a
#               credential name (a username, or an inventory 'credential' name) it tries, in
#               order: the environment variable NETOPS_SECRET_<NAME>, a command the user
#               configured (any vault or password manager CLI that prints the secret), then
#               the OS credential store (keyring, service 'netops-skills').
# Usage:        import credentials
#               creds = credentials.Credentials(inventory.get("credentials"))
#               pw = creds.get("svc-netops-ro")     # raises CredentialError if none found
#               creds.source("svc-netops-ro")       # where it came from, safe to print
#               credentials.store(name, secret)     # --set-credential: into the OS store
# Author:       G Talks Tech
# Notes:        See lib/README.md. Never prints, logs or writes a secret: errors name the
#               methods tried and why each failed, never a command's output. Secrets are
#               held in memory for one run, one lookup per credential name.
# ============================================================
import os
import re
import shlex
import shutil
import subprocess

import keyring

SERVICE = "netops-skills"
ENV_PREFIX = "NETOPS_SECRET_"
SETTINGS = {"command", "timeout"}
DEFAULT_TIMEOUT = 30


class CredentialError(Exception):
    """No method found the secret, or the settings are wrong. Never carries a secret."""


def env_name(name):
    """'svc-netops-ro' -> 'NETOPS_SECRET_SVC_NETOPS_RO'."""
    return ENV_PREFIX + re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")


def store(name, secret):
    """Save a secret in the OS credential store under `name` (what --set-credential does)."""
    keyring.set_password(SERVICE, name, secret)


class Credentials:
    """One run's credential lookups. `settings` is the inventory's `credentials:` block:
    command  (optional) argv list, or one line split like a shell would; '{name}' in it
             becomes the credential name. Runs with no shell and no stdin.
    timeout  (optional) seconds the command may take, default 30.
    """

    def __init__(self, settings=None):
        settings = settings or {}
        unknown = set(settings) - SETTINGS
        if unknown:
            raise CredentialError(f"unknown credentials setting(s) {sorted(unknown)}; "
                                  f"known: {sorted(SETTINGS)}")
        cmd = settings.get("command")
        self._command = shlex.split(cmd) if isinstance(cmd, str) else list(cmd or [])
        self._timeout = settings.get("timeout", DEFAULT_TIMEOUT)
        self._found = {}  # name -> (secret, source) or (None, error message)

    def __repr__(self):
        return f"<Credentials command={bool(self._command)} looked_up={sorted(self._found)}>"

    def get(self, name):
        """The secret for `name`. Raises CredentialError, naming each method tried."""
        if name not in self._found:
            self._found[name] = self._lookup(name)
        secret, info = self._found[name]
        if secret is None:
            raise CredentialError(info)
        return secret

    def source(self, name):
        """Where `name`'s secret came from: never the secret itself."""
        self.get(name)
        return self._found[name][1]

    def _lookup(self, name):
        tried = []
        var = env_name(name)
        if os.environ.get(var):
            return os.environ[var], f"environment variable {var}"
        tried.append(f"environment variable {var} (not set)")
        if self._command:
            secret, why = self._run(name)
            if secret:
                return secret, "command"
            tried.append(f"command {self._command[0]} ({why})")
        try:
            secret = keyring.get_password(SERVICE, name)
        except Exception as e:  # no usable backend, locked keychain
            secret, why = None, f"unavailable: {type(e).__name__}"
        else:
            why = "no entry"
        if secret:
            return secret, "OS credential store"
        tried.append(f"OS credential store, service '{SERVICE}' ({why})")
        return None, (f"no password found for '{name}': tried " + "; ".join(tried)
                      + f". Set {var}, configure a credentials command, or run --set-credential {name}")

    def _run(self, name):
        """(secret, None) or (None, why). The why never includes the command's stdout."""
        argv = [a.replace("{name}", name) for a in self._command]
        exe = shutil.which(argv[0])  # finds bw.cmd and the like on Windows, with no shell
        if not exe:
            return None, "not found on PATH"
        try:
            done = subprocess.run([exe, *argv[1:]], stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=self._timeout)
        except subprocess.TimeoutExpired:
            return None, f"timed out after {self._timeout}s"
        except OSError as e:
            return None, f"could not run: {type(e).__name__}"
        secret = done.stdout.rstrip("\r\n")
        if done.returncode != 0:
            # stderr usually says why (vault locked, item not found); drop any line that
            # repeats what the command printed on stdout, in case that was the secret
            lines = [l.strip() for l in done.stderr.splitlines() if l.strip()]
            lines = [l for l in lines if not (secret and secret in l)]
            return None, f"exit {done.returncode}" + (f": {lines[0][:120]}" if lines else "")
        if not secret:
            return None, "printed nothing"
        return secret, None
