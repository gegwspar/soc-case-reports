# Malicious "Invoice" Attachment Exploiting Equation Editor — SOC114

| Field | Value |
|---|---|
| Alert event time | 2021-01-31 15:48 (UTC+3) |
| Date investigated | 2026-11-20 |
| Category | Phishing |
| Severity | High |
| Verdict | True Positive |
| MITRE ATT&CK | T1598.001 (as in the alert); T1203 — Exploitation for Client Execution; T1204.002 — User Execution: Malicious File |

## 1. Alert summary
Rule "SOC114 - Malicious Attachment Detected - Phishing Alert" (EventID 45). A phishing email with the subject "Invoice" was delivered to `richard@letsdefend.io` from `accounting@cmail[.]carleton[.]ca` (SMTP `49.234.43.39`). The gateway action was **Allowed**, so the message reached the user's inbox. The attachment (MD5 `c9ad9506bcccfaa987ff9fc11b91698d`) is flagged as malicious on VirusTotal (38/62 vendors, `trojan.mathtype/abphisher`).

## 2. Timeline (UTC+3)
| Time | Event |
|---|---|
| 2021-01-31 15:48 | Email delivered to `richard@letsdefend.io` |
| After delivery | Attachment opened, `excel.exe` spawns `EQNEDT32.EXE`, which downloads `network.exe` from `andaluciabeach[.]net` |
| After download | Payload executed on the host (confirmed in Endpoint Security) |
| Response | Host `172.16.17.45` contained |

## 3. Investigation
- **Attachment:** it exploits the legacy Microsoft Equation Editor, consistent with CVE-2017-11882.
- **Process chain:** Log Management shows `excel.exe` spawning `EQNEDT32.EXE` on host `172.16.17.45`, which then sent a GET request to the URL below (destination `5.135.143.133`). The request was allowed. This chain confirms the user opened the attachment and the exploit was triggered.

  `hxxp://andaluciabeach[.]net/image/network[.]exe`

- **Threat intelligence:** VirusTotal lists the URL among the file's contacted URLs (8/93 detections).
- **Execution:** Endpoint Security confirmed the downloaded payload was executed on the host.
- **Scope:** no other users received the email or any other message from the sender. The incident is limited to a single host. The sender domain belongs to a university, so the account was most likely compromised and used to send the phishing message.

Playbook checks: attachment present, delivered to the user, analyzed as malicious, opened by the user.

## 4. IOCs
| Type | Value | Notes |
|---|---|---|
| Sender | `accounting@cmail[.]carleton[.]ca` | Likely compromised account |
| SMTP IP | `49.234.43.39` | Mail origin |
| Subject | `Invoice` | |
| MD5 | `c9ad9506bcccfaa987ff9fc11b91698d` | Attachment, `trojan.mathtype/abphisher`, 38/62 |
| URL | `hxxp://andaluciabeach[.]net/image/network[.]exe` | Payload download, 8/93 |
| Domain | `andaluciabeach[.]net` | Payload host |
| IP | `5.135.143.133` | Destination of the payload download |
| File | `network.exe` | Downloaded payload, executed on the host |
| Process chain | `excel.exe` → `EQNEDT32.EXE` | CVE-2017-11882 behavior |
| Host | `172.16.17.45` | Compromised |

## 5. Verdict
**True Positive.** The user opened the attachment, the Equation Editor exploit was triggered, and a payload was downloaded and executed on the host.

## 6. Containment and recommendations
**Actions taken**
- Isolated host `172.16.17.45`.
- Searched for other recipients and for other email from the sender: no additional victims.

**Recommendations**
- Block the sender, the domain `andaluciabeach[.]net`, the IPs and the file hashes on the email gateway, proxy and EDR.
- Reimage the compromised host and reset the credentials of the affected user.
- Make sure Microsoft Office is patched against CVE-2017-11882 and consider disabling the Equation Editor component.
- Hunt for the same IOCs on other hosts.
