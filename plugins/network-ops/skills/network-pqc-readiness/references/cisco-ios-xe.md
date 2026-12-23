# Cisco IOS XE

Read this when a device's platform is `cisco_ios`. It says where each use shows in the saved
output and how to read it. It holds no support facts: which model and release can do what comes from
Cisco's pages, every time.

## SSH

- `show-ip-ssh.txt` is what the device offers now. `SSH Enabled` means the server is on. The
  `KEX Algorithms:` line decides `post_quantum`: a name that starts with `mlkem` means
  `configured`. Quote that whole line.
- Cisco's names are `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and
  `mlkem1024nistp384-sha384` ([Cisco, post-quantum SSH](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/pqc-for-ssh.html),
  read 2026-12-23 with a web tool). `Hostkey Algorithms` is about identity, not this use.
- The running config shows the list only when someone changed it: `ip ssh server algorithm kex ...`.
  No such line means the default list, not that SSH is off.
- SSH is not in use when every `line vty` block has a `transport input` that leaves ssh out, or
  `none`. Read each block. With no `transport input` line, answer `unconfirmed`.
- No saved output shows which key exchange a live session used, so the best answer here is
  `configured`.
- The device can also be an SSH client. Its list is `ip ssh client algorithm kex ...`. Mention it in
  `reasoning` when it differs.

## Finding Cisco's support pages

- Search Cisco's site for the model's family name with "post-quantum" and the use, such as "SSH".
- Look for: the feature's configuration guide for that family, its release notes, and Cisco's blog
  for what is planned.
- www.cisco.com refuses scripts, so the script will often mark a correct Cisco quote as not
  checked. Quote it exactly all the same: the engineer opens the link and compares. When
  blogs.cisco.com says the same thing, add it as a second source, because the script can open it.
- Two families share model numbers and are different products: the
  [Cisco 8000 Series Secure Routers](https://www.cisco.com/c/en/us/products/collateral/networking/sdwan-routers/8000-series-secure-routers-faq.html)
  (which include C8200 and C8300) and the
  [Catalyst 8300 and 8200 Series Edge Platforms](https://www.cisco.com/c/en/us/products/collateral/routers/catalyst-8300-series-edge-platforms/cat-8300-8200-series-edge-plat-og.html).
  Match the whole product ID, and check which family the page means.

## Virtual images

A virtual image (CML's IOL, Catalyst 8000V) has `virtual_image` set. Cisco's hardware lists do not
name a lab image, so judge its release, and say in `reasoning` that the model could not be matched.
