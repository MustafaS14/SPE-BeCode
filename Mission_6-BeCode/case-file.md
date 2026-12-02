# Mission 6 — Harden, re-attack, triage

Working case file for Mission 6 (`BXL-Hamilton` / `02-SPE/MISSION-06`), seat 58, workstation `WKS-L58`, domain `hamilton.corp`. This is a living document — updated as each step is completed — not a final polished write-up yet. Per the briefing, there is no CTFd flag for this mission; the closed incidents in Sentinel and this document are the proof.

Status key: ✅ done · 🔄 in progress · ⏳ blocked / waiting · ⬜ not started

---

## Part 1 — Remediation

### Step 1 — Password left in a Group Policy object — ✅ done

**Before (from Mission 3 case file):** the local administrator password for `WKS-L58` was readable in plaintext (a `cpassword` value) inside the legacy GPO `Legacy - WKS-L58 Local Admin`, which any domain user can read regardless of whether the GPO is linked/applied anywhere.

**What I changed:** removed the `cpassword`/Groups Policy Preferences entry from that GPO, and reset the local administrator password on `WKS-L58` itself (since removing the file doesn't retroactively invalidate a password that was already exposed).

**Proof (to capture before final write-up):** screenshot of the GPO's Group Policy Preferences > Local Users and Groups with the entry removed, and confirmation the local admin password was rotated.

### Step 2 — Service account you roasted — ✅ done

**Before (from Mission 4 case file):** `svc-app58` had a weak password, crackable offline from an RC4-encrypted Kerberos service ticket requested with no special privileges.

**What I changed:**
- Set `msDS-SupportedEncryptionTypes` on `svc-app58` to AES-only (modern encryption), so RC4 tickets are no longer issued for it.
- Reset `svc-app58`'s password to a long, random value (via a tool other than `net user /domain`, which refuses this reset with "Access is denied" despite having the right — a known tool limitation, not a permissions problem).
- Replayed the Mission 4 attack (ticket request scoped to `svc-app58` only) and attempted to crack the result with the same wordlist (`rockyou.txt`) — fails now, both because the ticket is no longer RC4 and because the new password is out of wordlist range.

**Proof (to capture before final write-up):** `msDS-SupportedEncryptionTypes` attribute value, screenshot/log of the replayed ticket request showing AES encryption, and the failed crack attempt output (no cracked value recorded, per the "no secrets" rule).

### Step 3 — Weak passwords everywhere (domain password policy) — ⏳ blocked on coach

**Change request:** drafted and sent — see [`password-policy-change-request.md`](./password-policy-change-request.md): raise the Default Domain Policy minimum password length to 14 characters, plus a Fine-Grained Password Policy on the Service Accounts OU (20 characters, no expiry).

**Status:** waiting for the coach to apply the class-wide change. Once applied: attempt a weak-password reset on `svc-app58` and record the refusal as proof (if it's accepted instead, the policy isn't live yet — set a long random password again and tell the coach).

---

## Part 2 — Alert triage

### Step 4 — Collection fixed for new log sources — ✅ done

Data collection rule (`dcr-securityevents`) updated so PowerShell Operational (script block content) and Security log (local account/group changes) events from `WKS-L58` are ingested — required by several of the 8 rules in the pack.

### Step 5 — Rule pack imported — ✅ done

All 8 rules from `rules/M6_rule_pack.json` imported into the seat's own Sentinel workspace (`log-sentinel-lab`, resource group `rg-sentinel-lab`) via an Azure custom ARM deployment. Verified in the Defender portal Analytics page: 8/8 active, all enabled, severity mix matching the pack (High 2 / Medium 4 / Low 2 / Informational 0).

### Step 6 — Work the queue — ⬜ not started (queue empty so far)

Checked the incident queue — as of now, nothing from the new "M6 R0x" rules has fired yet. The IT change-calendar activity that should trip several of them (CHG-0412/0413/0414) runs on its own schedule; will keep checking back and triage as incidents land.

Reference: [`IT_CHANGE_CALENDAR.md`](./IT_CHANGE_CALENDAR.md) (pulled from the course repo — the answer key for what's expected vs. unexpected).

**Triage journal** (one row per incident, filled in as the queue fills):

| Incident | Rule | First seen | Verdict | Evidence | Reason | Action |
|---|---|---|---|---|---|---|
| _(none yet)_ | | | | | | |

### Step 7 — Escalate and clean up — ⬜ not started

Escalation notes for true positives (what happened, machine/account, evidence, timeline, recommendation) — to be written once Step 6 produces true positives. Cleanup on `WKS-L58` and proof of removal follow each escalation once the coach (second line) acknowledges it.

### Step 8 — Tune the noisiest rule — ⬜ not started

Will pick the rule generating the most non-true-positive incidents once the journal has enough data, propose a tuned KQL query, and test it against the queue's own data.

---

## No-secrets note

Per the briefing: no passwords, full tickets/hashes, or cracked values appear anywhere in this document — only encryption-type names and SHA256 proof-hashes where relevant.
