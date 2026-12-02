# IT change calendar — workstations (week of 23/11/2026)

This is the list of planned IT work on the hamilton.corp workstations. Use it when you triage alerts: activity that matches an entry here is expected; activity that does not match is not automatically malicious, and activity that only looks similar to an entry is not automatically legitimate.

All IT work below is pushed to the workstations by the IT management agent, which runs as SYSTEM on each machine.

| Ticket | Window (Brussels time) | Scope | What IT does |
|---|---|---|---|
| CHG-0410 | Mon 23/11 → Wed 25/11 | Your workstation | You rotate the password of your own svc-appNN service account and harden it (Mission 6, block 1). |
| CHG-0412 | Thu 26/11 09:00 → Fri 27/11 17:00 | All workstations | Deploy the daily inventory job: scheduled task `\HamiltonIT\Hamilton-Inventory`, runs as SYSTEM, writes to `C:\ProgramData\HamiltonIT\`. Run once on deployment. |
| CHG-0413 | Thu 26/11 09:00 → Fri 27/11 17:00 | All workstations | Create the local support account `hamilton-support` and add it to the local Administrators group. |
| CHG-0414 | Thu 26/11 09:00 → Fri 27/11 17:00 | All workstations | Pull the printer mapping script from the internal IT repository (`http://10.50.0.250/it/`) into `C:\ProgramData\HamiltonIT\`. |

| Ticket | Opened | Summary |
|---|---|---|
| INC-2291 | Thu 26/11 | Remote helpdesk session on the workstations for a network issue: the technician ran basic diagnostic commands and mistyped the `hamilton-support` password several times. |

Source: `becodeorg/BXL-Hamilton`, `02-SPE/MISSION-06/IT_CHANGE_CALENDAR.md`.
