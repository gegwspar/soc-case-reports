# Phishing with Excel 4.0 Macros — SOC146

| Field | Value |
|---|---|
| Alert event time | 2021-06-13 14:13 (UTC+3) |
| Date investigated | 2026-11-17 |
| Category | Phishing |
| Severity | High |
| Verdict | True Positive |
| MITRE ATT&CK | T1566 — Phishing |

## 1. Alert summary
The email "RE: Meeting Notes" was sent from `trenton@tritowncomputers.com` (SMTP IP `24.213.228.54`) to `lars@letsdefend.io` and was delivered (device action: Allowed). It carried a password-protected ZIP attachment containing an Excel file, matching the rule "Phishing Mail Detected - Excel 4.0 Macros".

## 2. Investigation
- **Email:** delivered to the user's mailbox, with an attachment. The ZIP is password-protected, an evasion technique that prevents antivirus scanning of the contents.
- **Attachment:** the Excel file was flagged as malicious by 40/61 vendors on VirusTotal. It drops two malicious DLLs (`iroto.dll` and `iroto1.dll`, 25/71 detections each), executed through `regsvr32 -s`.
- **Execution on the host:** endpoint logs for the user's host (`172.16.17.57`) show the malicious file was opened and executed. [confirm: add the process / CMD history evidence you saw, for example the `regsvr32` command]
- **Network:** `EXCEL.EXE` on the host connected to two external IPs: `192.232.219.67` (flagged as malicious on VirusTotal) and `188.213.19.81` (no detections, treated as suspicious because Excel contacted it right after the attachment was opened).
- **Scope:** [confirm: no other recipients in Email Security and no other internal host communicating with these IPs in Log Management]

Playbook checks: email delivered, attachment present, attachment malicious, file opened by the user.

## 3. IOCs
| Type | Value | Notes |
|---|---|---|
| Sender | `trenton@tritowncomputers.com` | Phishing sender |
| SMTP IP | `24.213.228.54` | Mail origin |
| Subject | `RE: Meeting Notes` | |
| SHA256 | `38b01a12b8dcd39ebdcf9e97772e848237330eb227e1ccee80125564b27377e5` | Password-protected ZIP |
| SHA256 | `1df68d55968bb9d2db4d0d18155188a03a442850ff543c8595166ac6987df820` | Malicious Excel file |
| File | `iroto.dll`, `iroto1.dll` | Dropped DLLs |
| IP | `192.232.219.67` | C2, malicious on VirusTotal |
| IP | `188.213.19.81` | Suspicious, contacted by Excel |

## 4. Verdict
**True Positive.** The attachment was opened and the host was compromised, with outbound communication to attacker infrastructure.

## 5. Containment and recommendations
**Actions taken**
- Isolated the affected host from the network.
- Added all IOCs to the case as artifacts.

**Recommendations**
- Block the sender, the IPs `24.213.228.54`, `192.232.219.67` and `188.213.19.81`, and the file hashes on the email gateway, firewall and EDR.
- Reset the credentials of the affected user.
- Reimage the compromised host instead of trying to clean it.
- Run a threat hunt for the same IOCs on other hosts.
