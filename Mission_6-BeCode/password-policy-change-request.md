# Change request — domain password policy

**From:** Mustafa (seat 58) **To:** Coach **Re:** Default Domain Policy minimum password length

## What I found

While fixing the Kerberoasting exposure on my seat's service account (`svc-app58`), I confirmed its password was weak enough to be in the `rockyou.txt` wordlist — it cracked from an offline-requested Kerberos ticket in well under a minute. The account itself wasn't misconfigured in any special way; it was simply allowed to have a short, guessable password because that's what the domain's password policy permits. The same policy applies to every account in the domain, human and service alike.

## The risk, in short

Any authenticated domain user can request a Kerberos service ticket for any account with a registered SPN, with no special privileges and no failed-logon event generated, then crack it offline at their own pace. A password policy that allows short/common passwords means that for a domain of this size, at least one service or user account will almost certainly be crackable this way — and whichever one it is becomes a ready-made foothold.

## Exact values I'm proposing

- Raise the **Default Domain Policy** minimum password length from its current setting to **14 characters** (complexity requirements left on).
- In addition, create a **Fine-Grained Password Policy** applied to the `Service Accounts` OU (all `svc-*` accounts) with a stricter minimum of **20 characters** and no maximum password age — service accounts don't need to be memorized or rotated on a human schedule, so they should default to long, random, non-expiring credentials rather than short ones a person might reuse or pick predictably.

## Which accounts are affected, and how

- The Default Domain Policy change affects **every account in the domain** (every seat's human login and every `svc-*` account). It only changes the rule enforced the *next time* a password is set — it does not force any existing password to change immediately, so nobody is locked out.
- The Fine-Grained Password Policy affects **only accounts in the Service Accounts OU** (i.e. the `svc-*` accounts across seats), and takes precedence over the Default Domain Policy for just those accounts. It's additive and doesn't touch human accounts.

## How to undo it

Both changes are single settings and fully reversible with no impact on existing passwords either way:
- Revert `Minimum password length` on the Default Domain Policy GPO to its previous value.
- Delete the Fine-Grained Password Policy object (or unlink it from the Service Accounts OU).

No account is disabled, locked out, or forced to reset as a side effect of either change or its rollback.

---

*Proof that the change took effect (attempted weak-password reset on `svc-app58`, refused) is recorded in the main Mission 6 case file once the coach confirms the policy change is live class-wide.*
