# Mission 7 — CTFd flags log

Tracks the four "Mission 7 · Case file" flags on the CTFd board (`HAM{...}` format), what was submitted, and how each was found. This is a progress log, not the hand-in — the hand-in is `case-file.md`. Per the no-secrets rule, nothing here is a password, hash, or cracked credential; flags are an IP, an account name, a MITRE technique id, and a ticket encryption-type code.

| # | Challenge | Format | Status | Submitted | How found |
|---|---|---|---|---|---|
| A | M7 — Intrusion source | `HAM{a.b.c.d}` | ✅ Correct | `HAM{10.50.0.100}` | Own workspace (`log-sentinel-lab`), `SecurityEvent` on `WKS-L58`: 5× failed logons (4625) then a successful network logon (4624, LogonType 3) and an RDP logon (4624, LogonType 10) for the local `helpdesk` account, all from source IP `10.50.0.100`, at 14:05:51–14:06:00 on 30/11/2026. |
| B | M7 — Pivot account | `HAM{name}` (account only, no machine/domain) | ✅ Correct | `HAM{training01}` | Same workspace: right after the `helpdesk` RDP session edits a scheduled task, `HAMILTON\training01` — a domain account — logs on four times back-to-back as Batch (4624, LogonType 4) at 14:07:44–14:08:45, i.e. the edited task firing under that domain identity. |
| C | M7 — Centrally-logged technique | `HAM{Txxxx.xxx}` (MITRE ATT&CK id) | ⏳ Not yet submitted | — | Challenge text confirms the central/shared workspace is named `log-hamilton`, and that this move "shows up only in the central logs, not on your workstation" — so it won't be in `WKS-L58`'s own `SecurityEvent` and needs a query against `log-hamilton` (the shared Mission 5 workspace) to identify. Not yet investigated. |
| D | M7 — Encryption verdict (self-check) | `HAM{0x..}` (ticket encryption-type byte) | ⏳ Not yet submitted — **only 1 attempt allowed, do not guess** | — | Asks for the Kerberos ticket encryption type seen on the *domain* side for `svc-app58` (the Mission 6 self-check), i.e. the `TicketEncryptionType` on a 4769 (Kerberos service ticket request) event in `log-hamilton`. Needs that exact query before submitting, since the board only allows one try. |

## Why C and D are still open

Both point at the same gap: everything confirmed so far (A, B) came from querying `SecurityEvent` scoped to `WKS-L58` inside our own seat's Sentinel workspace, `log-sentinel-lab`. Neither of these two challenges can be answered from that workspace — the case file's working log already flagged this ("the shared Mission 5 Sentinel workspace... has not been queried at all in this segment") before the flags page confirmed it in so many words. Next step is opening `log-hamilton` and running the equivalent account/event timeline there for the same 13:53–14:09 UTC window, then:
- for C, picking out whichever move in the already-built timeline (helpdesk brute force / RDP, the scheduled-task pivot to `training01`, `support-adm` creation, the `1100` log-service stop) has a counterpart entry only in `log-hamilton`, and mapping it to its MITRE technique id;
- for D, finding the 4769 event for `svc-app58` there and reading its `TicketEncryptionType` value directly — not inferring it from the Mission 6 password-policy writeup, since the board only gives one submission for this one.

## No-secrets note

Per the Mission 6/7 rule: no passwords, credentials, full tickets/hashes, or cracked values anywhere in this file — only the flag values themselves (an IP, an account name, a technique id, an encryption-type code), same as what's being submitted to the board.
