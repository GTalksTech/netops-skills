# Discovery logs in only to approved addresses, one hop at a time

To build the inventory, network-setup starts from one device the engineer names, logs in, and reads
its CDP and LLDP neighbors. It then stops. The neighbors come back as a list, the engineer approves
the ones to use, and only the next run, with those addresses on its command line, logs in to them.
Each round is one hop. The script enforces this, not only the skill's instructions: a neighbor's
address is printed and saved, never contacted.

Every login sends the engineer's password to whatever answers at that address, and a neighbor's name,
address and platform are only what that neighbor says about itself. The next hop may be a provider's
router, a customer's switch or a device someone plugged in. So public addresses are pointed out and
not suggested, text from a device is checked before it is used or shown, and a login that is refused
is not tried again, because repeated failures can lock the account.

We rejected a fully automatic crawl (it sends the password to devices nobody approved, and one wrong
hop leads into someone else's network). We rejected a ping sweep and SNMP (a sweep can set off alarms
and finds hosts, not network devices, and SNMP needs a second credential that many networks don't
have). We also rejected Netmiko's autodetect for finding a device's platform: in version 4.8.0 its
probes include `cat /etc/issue` and `uname -a`, which break the rule that a read-only skill sends only
show, get and display commands. The cost is one approval per hop, and devices that don't use CDP or
LLDP, firewalls above all, have to be asked for.
