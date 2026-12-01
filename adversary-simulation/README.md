# Phase 4: Adversary simulation

**Status, 1 December 2026:** attack chain run and investigated from DC01's own logs.
Custom detections in Wazuh and KQL are the next step.

I attacked my own lab from a Kali VM with a password spray, Kerberoasting and credential
reuse, then investigated what the domain controller recorded. This page covers what I planted,
what I ran, and what the logs show from the defender's side.

## Lab

| Machine | IP | Role |
|---|---|---|
| Kali Linux 2026.2 | `192.168.10.104` (DHCP from pfSense) | Attacker |
| DC01 | `192.168.10.10` | Windows Server 2022 domain controller, `lab.local` |
| Wazuh 4.14 | `192.168.10.20` | SIEM |

Before attacking, I confirmed DC01 audits **Success and Failure** for Logon, Credential
Validation, Kerberos Authentication Service and Kerberos Service Ticket Operations
(`auditpol`). Without those, every step below would be invisible to every tool.

![Kali VM on the internal labnet network with no shared folders](screenshots/setup-01-kali-vm-labnet.png)

![Kali leased 192.168.10.104 and reaches DC01](screenshots/setup-02-kali-reaches-dc01.png)

![NetExec banner: DC01, lab.local, Windows Server 2022, signing on, SMBv1 off, null auth allowed](screenshots/setup-03-dc01-smb-banner.png)

![DC01 audit policy: Success and Failure on all four subcategories](screenshots/setup-04-dc01-audit-policy.png)

## What I planted, and why

These weaknesses are deliberate, so the report records them. The passwords themselves aren't published.

- **A guessable password on `jsmith`**, built from a season, a year and a company name. It meets
  the domain's 14-character complexity policy, which is the point: policy alone doesn't stop the
  passwords that sprays try first.
- **`svc-sql` as a Kerberoasting target:** SPN `MSSQLSvc/dc01.lab.local:1433`, a fresh password
  that a wordlist can crack, and `msDS-SupportedEncryptionTypes = 4` (RC4 only). Patched DCs now
  issue AES tickets to accounts with no explicit setting, after Microsoft's 2026 RC4 changes
  (CVE-2026-20833), so I set RC4 on purpose to recreate the legacy service accounts real networks
  still carry.

For context, the domain locks an account after **5 failed attempts in 15 minutes**.

![Domain users and lockout policy](screenshots/setup-05-dc01-users-lockout.png)

![Planting the weak passwords, SPN and RC4 setting on DC01 (passwords redacted)](screenshots/setup-06-dc01-planted-weaknesses.png)

## Attack timeline

All times UTC. Kali stamps mark when I started each step. DC01 times are when the evidence was logged.

| Kali stamp | Step | ATT&CK | Evidence on DC01 |
|---|---|---|---|
| 18:46:37 | Attacker on `labnet` as `192.168.10.104` | | |
| 18:48:20 | Password spray: one password against 9 accounts over SMB (NetExec) | T1110.003 | 18:49:25 to 18:49:26: 8 × 4625 (logon type 3) and 1 × 4624 for `jsmith`, all from `192.168.10.104` |
| 18:52:24 | Kerberoasting `svc-sql` as `jsmith` (Impacket `GetUserSPNs`) | T1558.003 | 18:56:02: 4768 TGT for `jsmith`, then 4769 service ticket for `svc-sql` with encryption type `0x17` (RC4) |
| 19:02:37 | Offline cracking (John the Ripper) | none | Nothing. Cracking happens on the attacker's machine |
| 19:13:38 | SMB logon as `svc-sql` with the cracked password | T1078.002 | 19:09:05: 4776 and 4624 (logon type 3, NTLM) for `svc-sql` from `192.168.10.104` |

**Results of each step**

- **Spray:** `jsmith` was the one hit. The other eight returned `STATUS_LOGON_FAILURE`.
- **Kerberoasting:** returned an RC4 ticket (`$krb5tgs$23$`), confirming the planted setting.
- **Cracking:** hashcat found no OpenCL device inside the VM, so I used John. It cracked the ticket
  in under a second because **I seeded the wordlist with the password**. A long random password
  wouldn't fall to a wordlist like this.
- **Reuse:** `svc-sql` could read `IPC$`, `NETLOGON` and `SYSVOL` but had no access to `ADMIN$`
  or `C$`, so it isn't an administrator.

Screenshots from Kali, with passwords redacted:

![Step 1: the spray finds jsmith](screenshots/attack-01-password-spray.png)

![Step 2: an RC4 service ticket for svc-sql](screenshots/attack-02-kerberoasting.png)

![hashcat finds no OpenCL device in the VM](screenshots/attack-03-hashcat-no-opencl.png)

![Step 3: John cracks the ticket](screenshots/attack-04-john-cracked.png)

![Step 4: svc-sql share access, and the attack log with UTC stamps](screenshots/attack-05-svc-sql-reuse-and-attack-log.png)

**Clock skew.** DC01 logged the step 4 logon at 19:09:05, but Kali's stamp, written before the
command ran, says 19:13:38. The two clocks were at least four and a half minutes apart, close to
the five-minute skew Kerberos allows. Next run, sync Kali to DC01 first.

## Investigating from the defender's side

**Pipeline:** [`Export-SecurityEvents.ps1`](Export-SecurityEvents.ps1) on DC01, then CSV, then a free
Azure Data Explorer cluster (no Azure subscription needed), then KQL. The export names its columns
after Microsoft Sentinel's `SecurityEvent` table, so the queries carry over. All queries are in
[`investigation.kql`](investigation.kql).

### 1. Onboarding check

I loaded a quiet week first, 140 events. The per-event counts in KQL matched the counts PowerShell
printed exactly: 4624 × 111, 4625 × 5, 4648 × 4, 4768 × 11, 4769 × 8, 4771 × 1. The 4769s also
confirmed Kerberos service ticket auditing was on before the attack.

![PowerShell export on DC01 with counts per event ID](screenshots/investigation-01-baseline-export.png)

![The same counts in KQL after ingestion](screenshots/investigation-02-baseline-counts-verified.png)

### 2. A benign case first

The baseline held five failed logons between 15:52 and 15:54: logon type 2 (console) from
`127.0.0.1`. Four had SubStatus `0xC0000064` (no such user) because I'd typed `LAB/Administrator`
with a forward slash, which Windows reads as one username. One had `0xC000006A`, the right account
with the wrong password. A successful interactive logon at 15:55:23 confirmed it. I closed it as
benign: an administrator mistyping at the console. A naive "more than 3 failures in 5 minutes"
rule would have fired on it.

![Five console failures: forward-slash typos and one wrong password](screenshots/investigation-03-console-typos.png)

![A successful interactive logon at 15:55:23 confirms the theory](screenshots/investigation-04-typo-theory-confirmed.png)

### 3. Troubleshooting "no rows"

After loading the attack export, my first spray query returned nothing. Instead of rewriting it, I
checked whether the data had arrived. A count with `max(TimeGenerated)` showed the table had grown
from 140 to 240 rows a minute later. The first query had run before Data Explorer finished loading
the batch: delayed data, not a broken query.

![The first spray query returned no rows](screenshots/investigation-05-no-rows.png)

![The table had grown to 240 rows: the data was still loading](screenshots/investigation-06-data-arrived.png)

![The attack window by event ID](screenshots/investigation-07-attack-window-by-event.png)

### 4. What the spray looks like

| Accounts | SubStatus | Meaning |
|---|---|---|
| `sjones`, `ppatel`, `dbrown`, `ewilson` (real) | `0xC000006A` | Right user, wrong password |
| `amartin`, `tlee`, `rjohnson`, `kwright` (invented) | `0xC0000064` | No such user |

All eight came from `192.168.10.104`, all logon type 3, within half a second. Kali saw the same
`STATUS_LOGON_FAILURE` for every one, so the attacker couldn't tell which names were real, but
DC01's logs could. The key triage finding is the **one 4624 for `jsmith` from the same IP in the
same second**: the account that fell.

![Spray failures by SubStatus](screenshots/investigation-08-spray-substatus.png)

### 5. What gives Kerberoasting away

Every other service ticket in the attack window, DC01's own and the Administrator's, used AES
(`0x12`). The only RC4 ticket (`0x17`) was `jsmith` asking for `svc-sql` from Kali's IP. In a
network that has moved to AES, an RC4 service ticket is a strong signal on its own.

DC01 also logged an `ANONYMOUS LOGON` (4624, type 3) from Kali at 18:49:25 and 19:09:05. NetExec
opens an anonymous SMB session first, and DC01 accepts it (`Null Auth: True` in NetExec's banner).

## Findings

| Finding | Why it matters | Fix |
|---|---|---|
| A seasonal password passes the 14-character policy | It's what sprays try first | Ban predictable patterns, prefer long passphrases, and detect failures across accounts |
| `svc-sql` has an SPN, RC4 and a crackable password | Any domain user can request its ticket and crack it offline | Use a group managed service account or a long random password, remove RC4, and alert on its tickets |
| DC01 accepts anonymous SMB sessions | Lets anyone on the network enumerate | Restrict anonymous access with the CIS "Network access" settings |
| Kali's and DC01's clocks disagreed by over 4 minutes | Breaks timelines and, past 5 minutes, Kerberos | Sync everything to DC01 with NTP |

## Lessons

- A spray stays under lockout by trying each account once, so detect it **across accounts from one
  source**, not by counting failures on one account.
- SubStatus tells you whether an attacker is guessing usernames or passwords.
- Offline cracking is invisible to any SIEM. Catching the ticket request is what counts.
- When a query comes back empty, check the data has arrived before debugging the query.

## Next

- [ ] Custom Wazuh rules for the spray, Kerberoasting (RC4 ticket and a honey-SPN rule on `svc-sql`)
      and the `svc-sql` network logon, mapped to ATT&CK
- [ ] Matching KQL detections, each tested to fire on this attack and stay quiet on the console typos
- [ ] A second run to measure time to detect
- [ ] Apply the fixes above, then rerun to confirm the attacks fail

## Files

| File | Purpose |
|---|---|
| [`Export-SecurityEvents.ps1`](Export-SecurityEvents.ps1) | Exports DC01's logon and Kerberos events to CSV |
| [`investigation.kql`](investigation.kql) | Every query used above |
| [`screenshots/`](screenshots/) | Setup, attack and investigation evidence, in order. Passwords are redacted |

Kept out of the repo: the ticket hash, the wordlist and the raw CSV exports.
