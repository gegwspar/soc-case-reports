# Phishing Email "COVID19 Vaccine" — SOC140

| Field | Value |
|---|---|
| Alert event time | 2021-03-21 12:26 (UTC+3) |
| Date investigated | 2026-11-20 |
| Category | Phishing |
| Severity | Medium |
| Verdict | True Positive |
| MITRE ATT&CK | T1566.001 — Spearphishing Attachment |

## 1. Alert summary
Rule "SOC140 - Phishing Mail Detected - Suspicious Task Scheduler" (EventID 82). The email with subject "COVID19 Vaccine" was sent by `aaronluo@cmail[.]carleton[.]ca` (SMTP IP `189.162.189.159`) to `mark@letsdefend.io`. It carried an attachment flagged on VirusTotal as `trojan.fraud/abdownloader`. The device action was **Blocked**.

## 2. Timeline
| Date | Event |
|---|---|
| 2021-03-07 | Same sender sends a malicious email with an Emotet macro to `nicolas@letsdefend.io` (from IP `221.181.185.237`) |
| 2021-03-21 12:26 (UTC+3) | "COVID19 Vaccine" email sent to `mark@letsdefend.io`, blocked by Email Security (alert triggered) |

## 3. Investigation
- **Delivery:** the email was blocked by Email Security and never reached the recipient's mailbox, so no removal was needed.
- **Exchange Server (`172.16.20.3`):** no abnormal activity. `AcroRd32.exe` (hash `357b03e0b8d0c30713f2c41ce60583c5`, opened on 2020-09-20) is a legitimate PDF reader execution that predates the email and is unrelated to the incident.
- **Recipient host `MarkPRD` (`172.16.17.88`):** did not receive the email and shows no terminal, browser or network activity related to it.
- **Sender history:** searching the sender in Email Security showed the same address sent another malicious email on 2021-03-07 (Emotet macro, `trojan.x97m/emotetdldr`) to `nicolas@letsdefend.io` (`172.16.17.37`). On that host, obfuscated PowerShell commands were found in the terminal history, indicating execution and compromise. This confirms the sender is part of a phishing campaign.

Playbook checks: email not delivered, attachment malicious, attachment present.

## 4. IOCs
| Type | Value | Notes |
|---|---|---|
| Sender | `aaronluo@cmail[.]carleton[.]ca` | Phishing sender, repeat offender |
| SMTP IP | `189.162.189.159` | Source of the "COVID19 Vaccine" email |
| Subject | `COVID19 Vaccine` | |
| SHA256 | `39fb927c32221134a423760c5d1f58bca4cbbcc87c891c79e390a22b63608eb4` | Attachment, `trojan.fraud/abdownloader` |
| SMTP IP | `221.181.185.237` | Source of the earlier Emotet email (2021-03-07) |
| SHA256 | `8b84bbf5fee07dd41cfaecbc527da1fed3bcf4adab2541a00f55422093f216fb` | Earlier attachment, `trojan.x97m/emotetdldr` |

## 5. Verdict
**True Positive.** The email is malicious and part of a campaign, but it was blocked and there is no evidence of execution on the recipient's host.

## 6. Containment and recommendations
**Actions taken**
- No containment was required for this case, since the email was blocked.

**Recommendations**
- Block the sender, the IPs and the file hashes on the email gateway.
- Treat the earlier email to `nicolas@letsdefend.io` as a separate compromise: the PowerShell activity on that host needs its own investigation and containment.
- Search for other emails from the same sender and from the same IPs.
