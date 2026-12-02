# Mission 7 — Investigate an intrusion, end to end

Working case file for Mission 7 (`BXL-Hamilton` / `02-SPE/MISSION-07`), seat 58, workstation `WKS-L58`, domain `hamilton.corp`. **Not started yet** — blocked until Mission 6 is fully complete (triage, escalation, tuning, and the Mission 6 write-up), per plan. This file is scaffolded now so the record exists from the start; it will fill in as the investigation progresses.

There is no fixed procedure for this mission — it's an open investigation, not a checklist — so this file tracks the six required hand-in parts plus a working log, rather than numbered steps.

Status key: ✅ done · 🔄 in progress · ⏳ blocked / waiting · ⬜ not started

---

## Working log (chronological, filled in as the investigation happens)

_(nothing yet — Mission 7 has not started)_

---

## 1. Executive summary — ⬜ not started

Plain-language summary for a non-technical reader: what happened on `WKS-L58`, how serious it was, whether it's contained now.

## 2. Timeline of the full chain — ⬜ not started

Every move, timestamped and in order, each with the evidence (query run + result returned) and which workspace (own Sentinel `log-sentinel-lab` vs. the shared Mission 5 workspace) it came from.

| Time | Move | Evidence | Workspace |
|---|---|---|---|
| | | | |

## 3. MITRE ATT&CK mapping — ⬜ not started

Technique behind each move in the chain, worked out independently (not copied from a classmate's seat).

## 4. Mission 6 hardening self-check — ⬜ not started

Verdict on whether the Mission 6 fix(es) held against this intruder, with the evidence (expected: the Kerberoasting fix from Mission 6 Step 2, checked against the encryption type seen on the replay in the shared workspace).

## 5. Containment — ⬜ not started

What was removed/changed on `WKS-L58`, proof it's gone, and the change request for the one thing not within seat-58 rights (an account in the chain that belongs to the domain, not this seat).

## 6. Detection recommendation — ⬜ not started

One rule/setting proposal for the move that was slowest to find, and why the Mission 6 rule pack missed it.

---

## Flags (progress checks only, not the deliverable)

| Flag | What it is | Status |
|---|---|---|
| A | Source address of the intrusion onto the seat | ⬜ |
| B | The account in the chain not seat-58's to contain | ⬜ |
| C | MITRE technique of the move visible only in the shared workspace | ⬜ |
| D | Encryption type from the Mission 6 self-check | ⬜ |

## No-secrets note

Per the briefing: no passwords, credentials, full tickets/hashes, or cracked values anywhere in this document — only encryption-type names (first characters of a ticket) where relevant, same rule as Mission 6.
