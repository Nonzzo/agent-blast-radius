# What broke

Append as it happens.

## Milestone 0
- **The first deploy left the VM with no firewall.** The script changed directory before copying the rules, so the
  copy failed. `make check-vm` caught it: internet, DNS and container checks all failed. It also served as the control,
  because with no firewall the VM really did reach the Mac's LAN address. `hostLoopback: false` alone doesn't stop that.
- **A check failed while the protection worked.** It looked for sudo's "password is required" message. Ubuntu 26.04
  words the refusal differently. The check now looks at what happened, not at the wording.
- **A failed deploy looked like a success.** Piping `make deploy` into `tail` returned `tail`'s exit code, so the next
  step ran anyway.

## Milestone 1
- **Most of the official conformance suite doesn't apply.** 7 checks failed on the first run, all for features this server
  doesn't have. Excusing whole scenarios would have hidden 25 checks that do apply, so each one is excused by name.
