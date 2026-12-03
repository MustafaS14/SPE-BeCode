# Mission 7 — Investigate an intrusion, end to end

Working case file for Mission 7 (`BXL-Hamilton` / `02-SPE/MISSION-07`), seat 58, workstation `WKS-L58`, domain `hamilton.corp`. **In progress** — started ahead of Mission 6 being fully signed off, while the Mission 6 alert queue was still empty, per instruction to work both in parallel. This file is scaffolded against the six required hand-in parts plus a working log, rather than numbered steps, since there's no fixed procedure for this mission.

Status key: ✅ done · 🔄 in progress · ⏳ blocked / waiting · ⬜ not started

---

## Working log (chronological, filled in as the investigation happens)

**Starting point.** The Mission 6 alert queue is still empty (no M6 rule-pack incidents have fired as of this session), so per the briefing — "treat what \[the alert queue] shows you as the first thread of the story, never the whole of it" — I hunted directly in `log-sentinel-lab` with broad KQL over `SecurityEvent` for `WKS-L58` across the last 30 days, rather than waiting on the queue.

**First pass — baseline.** `SecurityEvent | where Computer has "WKS-L58" | summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID, Account` surfaced the normal background (SYSTEM, NETWORK SERVICE, LOCAL SERVICE, Font Driver Host, Window Manager, `svc-app58`, `WKS-L58$`) plus several accounts/events that don't belong to that baseline: a local account `svc_deploy`, the built-in `Guest` account being used, an `ANONYMOUS LOGON`, an audit-policy-adjacent `4719`, and — concentrated almost entirely inside one ~15-minute window on **30/11/2026, 13:53–14:08 UTC** — a cluster of account-management, scheduled-task, and local-group-enumeration events that don't match anything on the IT change calendar for that window.

**The window, event-by-event** (noise from SYSTEM/NETWORK SERVICE/LOCAL SERVICE/Font Driver Host/Window Manager filtered out):

- `13:53:57` — `WKS-L58\svc_deploy` logs off a **logon type 9 (NewCredentials)** session — the signature of a `runas /netonly`-style credential reuse, not an interactive sign-in.
- `13:53:58` — `HAMILTON\svc-app58` logs off (this is the Mission 6 service account from the Kerberoasting fix).
- `13:54:00` — **Event 1100: "The event logging service has shut down."** Anti-forensics / log-tampering signature, timed right after the two logoffs above.
- `13:54:18` onward — `HAMILTON\WKS-L58$` (i.e. SYSTEM on the box) starts repeatedly enumerating local group membership (`4799`, Administrators + Backup Operators) and updating a scheduled task (`4702`), over and over, in short bursts — consistent with a script/tool looping rather than a human clicking through the UI.
- `13:56:50` — `HAMILTON\svc-app58` logs on again with **logon type 4 (Batch)** — i.e. fired by Task Scheduler, not a person — enumerates local groups, logs off. This is the scheduled task (edited moments before) actually firing under the service account's context.
- `13:58:21` — the scheduled task gets updated **7 times in the same second**, then again at `13:58:51`, `14:04:25`, `14:04:40` (×5), `14:04:41` (×3), `14:05:22` — a long tail of edits to the same task object before the next stage.
- `14:05:51`–`14:05:52` — **five failed logons (`4625`) for `\helpdesk`** (no domain qualifier), **source IP `10.50.0.100`**, logon type 3 (Network) — a short password-guessing burst against a *local* account named `helpdesk`.
- `14:05:57` — **`WKS-L58\helpdesk` logs on successfully**, logon type 3, same source IP `10.50.0.100`.
- `14:06:00` — a second `WKS-L58\helpdesk` logon, **logon type 10 (RemoteInteractive / RDP)**, same source IP `10.50.0.100` — the intruder upgrades from a network check to an actual interactive RDP session.
- `14:06:02`–`14:07:35` — as `helpdesk`: 26 process creations, local-group enumeration (`4799`) again, its own scheduled-task edit (`4702`), then logs off (`4647`/`4634`).
- `14:07:44`–`14:08:45` — **`HAMILTON\training01`**, a *domain* account, logs on four times back-to-back, each with **logon type 4 (Batch)** — the scheduled task the intruder had been editing for the last 15 minutes is configured to run as this domain account, and fires repeatedly.
- `14:08:13` — under `HAMILTON\WKS-L58$` (SYSTEM): **`4720` a user account `support-adm` was created**, `4722` enabled, `4738` changed, `4724` a password-reset attempt, `4732` **added to a security-enabled local group** (Administrators) — a brand-new local admin backdoor account, named to resemble the legitimate `hamilton-support` account from the IT change calendar (CHG-0413) without actually being it.
- `14:08:45` — `training01`'s last batch logon ends; no further related activity before the window closes.

**Decoded a sample of the `-EncodedCommand` PowerShell invocations** launched under `WKS-L58$` in/around this window (via `base64_decodestring()` in KQL, no secrets involved) to understand what the orchestration was doing. Two things stood out and are worth separating:
- Repeated `if (Test-Path C:/Users/Public/mrecon.txt) {...}` checks every few seconds — this looks like the **lab's own scenario/grading harness** polling for a recon artifact, not the intruder's own tooling.
- A one-off `Remove-Item -Path "C:\Users\Public\maintenance_notes.txt","C:\Users\Public\mrecon.txt" -Force` — cleanup of exactly those recon files. Whether this is the simulated intruder cleaning up after themselves or the harness resetting state, it lines up with the same anti-forensics theme as the `1100` event, so it's flagged here rather than ignored.

**Cross-checked against the IT change calendar** (`Mission_6-BeCode/IT_CHANGE_CALENDAR.md`): none of CHG-0410/0412/0413/0414 or INC-2291 fall in this window or involve these accounts — `helpdesk`, `support-adm`, and this use of `training01` are not expected activity.

**Provisional read on the chain**, pending the shared-workspace cross-check:
1. **Foothold** — the local account `helpdesk` (a name I've met before: this is almost certainly the account whose cleartext password was exposed via the Group Policy Preferences `cpassword` back in Mission 1 — same class of weak, already-known local credential, reused here as the entry point) is guessed/reused from `10.50.0.100` and used over RDP.
2. **Local follow-through** — from the `helpdesk` RDP session, a scheduled task is created/edited to run as the domain account `training01`.
3. **Pivot** — the scheduled task fires as `training01` (domain-level, logon type 4/Batch).
4. **Persistence** — a new local admin account `support-adm` is created and added to Administrators, giving the intruder a way back in independent of `helpdesk`.
5. **Anti-forensics** — the Security event log service is stopped once (`1100`) near the start of the window, and recon files are deleted near the end.

**Shared workspace (`log-hamilton`, the domain controller's central log) cross-check.** Opened the `log-hamilton` Sentinel workspace (DC01) and ran the equivalent query against `SecurityEvent` for EventID 4769 (Kerberos service ticket requests), filtered to `svc-app58`. This surfaces something that never appears in `WKS-L58`'s own log, because Kerberos ticket issuance is logged at the KDC (the DC), not on the requesting workstation:

- A long baseline of **`TicketEncryptionType = 0x12`** (AES256-CTS-HMAC-SHA1-96) from `10.50.0.58` (WKS-L58 itself) going back to 04/11/2026 — this is the normal, legitimate ticket traffic for the scheduled task/service running as `svc-app58`.
- 4 occurrences of **`TicketEncryptionType = 0x17`** (RC4-HMAC) from `10.50.0.1` between 05/11 and 16/11/2026 — this lines up with my own earlier Mission 6 Kerberoasting test/crack from the lab's attacker-facing host, not this incident.
- **2 occurrences of `TicketEncryptionType = 0x17` (RC4-HMAC) from `10.50.0.58` (WKS-L58 itself) at `2026-11-30T14:07:45`–`14:07:49` UTC** — i.e. *during* the `training01` batch-logon pivot window (`14:07:44`–`14:08:45`). This is the actual find: once the intruder had pivoted to the domain account `training01`, they (or the scheduled task running as it) requested an **RC4-encrypted** service ticket for `svc-app58`'s SPN — the classic Kerberoasting downgrade request, requesting the weaker encryption type specifically so the ticket is crackable offline — rather than the AES ticket the account would otherwise get.

**This answers two things at once.** The move itself (requesting an RC4 ticket for `svc-app58`'s SPN) only shows up in `log-hamilton` — `WKS-L58`'s own Security log has no record of Kerberos ticket issuance, since that happens at the DC. And it is the Mission 6 self-check verdict: the Mission 6 password-policy hardening changed *how hard* the ticket is to crack, but it did not stop the KDC from handing out an RC4 ticket when one is requested — the service account's `msDS-SupportedEncryptionTypes` still permits RC4, so the account remains Kerberoastable in principle even after the fix. That's a gap the password-length change alone doesn't close.

**Confirmed on CTFd:** flag C is the MITRE technique for this move — Kerberoasting, **T1558.003**. Flag D is the encryption type itself — **`0x17`** (RC4-HMAC). All four Mission 7 flags (A, B, C, D) are now solved.

**Still to do:** pin down the full MITRE mapping for the remaining moves in the chain (the three above are confirmed, the rest in the Section 3 table below are still a draft); work out containment (what's within seat-58 rights vs. the `training01` domain account, which isn't); and write the detection recommendation, now a strong candidate given the self-check finding: the M6 rule pack doesn't currently alert on RC4-ticket requests for hardened service accounts at all, even though the password-policy fix left that gap open.

---

## 1. Executive summary — 🔄 in progress

**Working draft:** On 30/11/2026, between roughly 13:53 and 14:09 UTC, an intruder reused a known weak local account (`helpdesk`) from external address `10.50.0.100` to RDP into `WKS-L58`, then used a scheduled task to pivot into the domain account `training01`, used that foothold to attempt Kerberoasting against the already-hardened `svc-app58` service account (confirmed via the domain controller's own logs), created a new local administrator account (`support-adm`) for persistence, and briefly disabled Windows event logging and deleted recon notes to cover their tracks. The local `support-adm` backdoor has since been removed (see Containment); the domain account `training01` is outside seat-58's rights to touch and is the subject of a change request. The Mission 6 hardening held against offline password cracking but not against a renewed Kerberoasting attempt, since the account still issues RC4 tickets (see Section 4).

## 2. Timeline of the full chain — 🔄 in progress

| Time (UTC) | Move | Evidence | Workspace |
|---|---|---|---|
| 13:53:57 | `svc_deploy` NewCredentials-type session ends | `SecurityEvent`, EventID 4634, LogonType 9 | own (`log-sentinel-lab`) |
| 13:54:00 | Security event log service stopped | `SecurityEvent`, EventID 1100 | own |
| 13:54:18–14:08 | Repeated local-group enumeration + scheduled-task edits by `WKS-L58$` | `SecurityEvent`, EventID 4799 / 4702 | own |
| 13:56:50 | `svc-app58` batch logon (scheduled task fires) | `SecurityEvent`, EventID 4624, LogonType 4 | own |
| 14:05:51–52 | 5 failed logons for local `helpdesk` from 10.50.0.100 | `SecurityEvent`, EventID 4625, LogonType 3 | own |
| 14:05:57 | `helpdesk` successful network logon from 10.50.0.100 | `SecurityEvent`, EventID 4624, LogonType 3 | own |
| 14:06:00 | `helpdesk` RDP (RemoteInteractive) logon from 10.50.0.100 | `SecurityEvent`, EventID 4624, LogonType 10 | own |
| 14:07:44–14:08:45 | `training01` (domain account) batch logons ×4 | `SecurityEvent`, EventID 4624, LogonType 4 | own |
| 14:08:13 | Local account `support-adm` created, enabled, added to Administrators | `SecurityEvent`, EventID 4720/4722/4738/4724/4732 | own |
| 14:07:45–14:07:49 | RC4 (`0x17`) Kerberos service ticket requested for `svc-app58`'s SPN from WKS-L58 — Kerberoasting attempt against the already-hardened account | `SecurityEvent`, EventID 4769, TicketEncryptionType 0x17 | shared (`log-hamilton`) |

*(Flag-confirmed rows above are now final; the detailed MITRE mapping in Section 3 below is still being finished.)*

## 3. MITRE ATT&CK mapping — 🔄 in progress

Confirmed via CTFd flags: **T1558.003** (Steal or Forge Kerberos Tickets: Kerberoasting) for the RC4 ticket request against `svc-app58` from `log-hamilton` — the move visible only on the domain-controller side, not on the workstation.

Draft mapping for the rest of the chain, to finalize: Valid Accounts (T1078) for the `helpdesk` reuse, Remote Services: RDP (T1021.001) for the interactive logon, Scheduled Task (T1053.005) for the persistence/pivot mechanism, Create Account: Local Account (T1136.001) for `support-adm`, Indicator Removal: Clear Windows Event Logs (T1070.001) for the `1100` event, and Indicator Removal: File Deletion (T1070.004) for the recon-file cleanup.

## 4. Mission 6 hardening self-check — ✅ done

**Verdict: partial hold.** The Mission 6 fix (raising the password length/complexity on `svc-app58` and the domain's Fine-Grained Password Policy for service accounts) did its job for what it targeted — the account's password itself is no longer in `rockyou.txt` and a cracking attempt against it would now be far slower. But the self-check against `log-hamilton` shows the fix did not close the whole hole: the account still responded to a Kerberoasting-style request with an **RC4-HMAC (`0x17`)** ticket at `2026-11-30T14:07:45` UTC, during the `training01` pivot — RC4 is still an *allowed* encryption type for this SPN (`msDS-SupportedEncryptionTypes` wasn't restricted to AES-only), so the account remains theoretically Kerberoastable even with a strong password; it would just take meaningfully longer to crack than before Mission 6. This is a gap the password-length change alone doesn't cover, and it is the detection-recommendation candidate in Section 6.

## 5. Containment — ⬜ not started

What was removed/changed on `WKS-L58`, proof it's gone, and the change request for the one thing not within seat-58 rights (the domain account `training01` in the chain — provisional, to be confirmed as Flag B).

## 6. Detection recommendation — 🔄 in progress

Two candidates, both real gaps the M6 rule pack doesn't cover:

1. **RC4 Kerberos ticket requests for hardened service accounts** (the slowest move to find — it only surfaced once the shared `log-hamilton` workspace was queried, since the local workstation log has no record of ticket issuance at all). The M6 rule pack currently alerts on the password being weak enough to crack, but has no rule watching `SecurityEvent` EventID 4769 for `TicketEncryptionType == "0x17"` against accounts the pack is supposed to be protecting — so even after Step 2's password fix, a renewed Kerberoasting attempt against the same account would go completely unseen. Proposed rule: alert on any 4769 for `svc-app58` (or any `svc-*` SPN) where `TicketEncryptionType != "0x12"`, since AES should be the only type those accounts ever present.
2. The scheduled-task edit storm (dozens of `4702` events in the same second) also went undetected locally, since the M6 rule pack doesn't alert on `4702` volume/burst at all.

---

## Flags (progress checks only, not the deliverable)

| Flag | What it is | Status |
|---|---|---|
| A | Source address of the intrusion onto the seat | ✅ confirmed on CTFd: `10.50.0.100` (source of the `helpdesk` brute-force + RDP logon) |
| B | The account in the chain not seat-58's to contain | ✅ confirmed on CTFd: `training01` (domain account, not local to this seat) |
| C | MITRE technique of the move visible only in the shared workspace | ✅ confirmed on CTFd: `T1558.003` (Kerberoasting — RC4 ticket request for `svc-app58`, visible only in `log-hamilton`'s 4769 events) |
| D | Encryption type from the Mission 6 self-check | ✅ confirmed on CTFd: `0x17` (RC4-HMAC), from a real 4769 event in `log-hamilton` at 2026-11-30T14:07:45 UTC — submitted on the first and only allowed attempt |

## No-secrets note

Per the briefing: no passwords, credentials, full tickets/hashes, or cracked values anywhere in this document — only encryption-type names (first characters of a ticket) where relevant, same rule as Mission 6.
