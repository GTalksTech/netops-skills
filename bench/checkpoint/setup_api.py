#!/usr/bin/env python3
# ============================================================
# Script:       setup_api.py
# Purpose:      Two things on the Check Point bench VM, through its Management API: install a policy that
#               lets everything through (the starter policy blocks SSH), and make a read-only API admin.
# Usage:        py bench/checkpoint/setup_api.py [--host 192.168.87.92] [--gateway cp-bench-01]
# Dependencies: Python 3.9+, keyring. Passwords come from the OS credential store:
#                 service netops-bench, user checkpoint-mgmt-admin: the management admin
#                 service netops-skills, user checkpoint-api-ro: the read-only API admin (made if missing)
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (bench/checkpoint)
# Notes:        For the bench only. It allows all traffic and does not check the VM's self-signed
#               certificate, so it only talks to a private address. Prints no password.
# ============================================================
"""Install an allow-all policy and a read-only API admin on the Check Point bench VM."""
import argparse
import http.client
import ipaddress
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request

import keyring

ADMIN, READ_ONLY = "mgmtadmin", "netops-api-ro"
ADMIN_PASSWORD = ("netops-bench", "checkpoint-mgmt-admin")          # service, user in the credential store
READ_ONLY_PASSWORD = ("netops-skills", "checkpoint-api-ro")
INTERFACES = (("eth0", None, 24), ("eth1", "10.92.0.1", 29), ("eth1.10", "10.92.10.1", 24),
              ("eth1.30", "10.92.30.1", 24), ("eth2", "10.92.20.1", 24), ("bond1", "10.92.40.1", 24))


class Api:
    """One Management API session. Every call returns the answer, or stops with the API's message."""

    def __init__(self, host, user, password, **login):
        self.host, self.sid = host, None
        self.sid = self("login", user=user, password=password, **login)["sid"]

    def send(self, command, body):
        headers = {"Content-Type": "application/json", **({"X-chkp-sid": self.sid} if self.sid else {})}
        request = urllib.request.Request(f"https://{self.host}/web_api/{command}", json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(request, context=ssl._create_unverified_context(), timeout=120) as answer:
                return answer.status, json.load(answer)
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.load(e)
            except ValueError:
                return e.code, {"message": "not an API answer. Is this address an allowed API client?"}

    def __call__(self, command, missing_ok=False, **body):
        status, answer = self.send(command, {k.replace("_", "-"): v for k, v in body.items()})
        if status == 200:
            return answer
        if missing_ok and answer.get("code") == "generic_err_object_not_found":
            return None
        reasons = [answer.get("message", "")] + [e.get("message", "") for e in answer.get("errors", [])]
        sys.exit(f"{command}: {status} {' / '.join(r for r in reasons if r)}")

    def finish(self, command, every=4, **body):
        """A call the server works on in the background: wait for it, and stop if it fails."""
        task_id, status = self(command, **body)["task-id"], "in progress"
        while status == "in progress":
            time.sleep(every)
            try:
                status = self("show-task", task_id=task_id)["tasks"][0]["status"]
            except (ConnectionError, http.client.HTTPException):
                pass            # the server drops connections while it publishes an admin
        if status != "succeeded":
            sys.exit(f"{command}: {status}")


def allow_all(api, gateway):
    """Turn the one rule of the starter policy into 'accept everything' and install it."""
    api("set-simple-gateway", name=gateway, interfaces=[
        {"name": name, "ipv4-address": ip or api.host, "ipv4-mask-length": length, "anti-spoofing": False, "topology": "internal"}
        for name, ip, length in INTERFACES])
    api("set-access-rule", name="Cleanup rule", layer="Network", action="Accept")
    api.finish("publish")
    api.finish("install-policy", policy_package="Standard", access=True, targets=[gateway])


def read_only_admin(api):
    """Make the read-only admin and store its password. False if it is there already: it is left alone."""
    stored = keyring.get_password(*READ_ONLY_PASSWORD)
    if api("show-administrator", missing_ok=True, name=READ_ONLY) is not None:
        if not stored:
            sys.exit(f"{READ_ONLY} is already there, but its password is not stored. Delete it in SmartConsole and run this again")
        return False
    password = stored or secrets.token_urlsafe(18)
    api("add-administrator", name=READ_ONLY, authentication_method="check point password", password=password,
        must_change_password=False, permissions_profile="Read Only All")
    api.finish("publish")
    keyring.set_password(*READ_ONLY_PASSWORD, password)
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="192.168.87.92")
    ap.add_argument("--gateway", default="cp-bench-01")
    a = ap.parse_args(argv)
    if not ipaddress.ip_address(a.host).is_private:
        ap.error("--host has to be a private address: the certificate is not checked")
    admin = keyring.get_password(*ADMIN_PASSWORD) or sys.exit("no password stored: py -m keyring set " + " ".join(ADMIN_PASSWORD))
    allow_all(Api(a.host, ADMIN, admin), a.gateway)
    print("policy installed")
    made = read_only_admin(Api(a.host, ADMIN, admin, domain="System Data"))
    print(f"read-only API admin {READ_ONLY}: {'made' if made else 'already there'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
