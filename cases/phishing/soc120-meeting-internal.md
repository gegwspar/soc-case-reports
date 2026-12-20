# Internal "Meeting" Email and Blocked Executable Download — SOC120

| Field | Value |
|---|---|
| Alert event time | 2021-02-07 04:24 (UTC+3) |
| Date investigated | 2026-11-20 |
| Category | Phishing alert (internal to internal) |
| Severity | Medium |
| Verdict | E-mail: False Positive. [confirm: final classification you chose when closing the alert] |
| MITRE ATT&CK | N/A for the e-mail; T1105 — Ingress Tool Transfer (blocked download) |

## 1. Alert summary
Rule "SOC120 - Phishing Mail Detected - Internal to Internal" (EventID 52). The email with subject "Meeting" was sent from `john@letsdefend.io` to `susie@letsdefend.io` through the SMTP server `172.16.20.3` (device action: Allowed). The alert was investigated to determine whether it was a phishing attempt.

## 2. Timeline
| Time | Event |
|---|---|
| 2021-02-06 21:24:09 (Email Security view) / 2021-02-07 04:24:09 (+03:00, alert) | John sends the email to Susie. The two timestamps refer to the same event and differ only because of the time zone each platform view uses |
| 2021-02-07 11:32:28 | Host `172.16.17.5` (Susie) attempts to download an executable from an external URL. The request is **blocked** |

## 3. Investigation

**E-mail analysis**
- The body has a single sentence asking whether Susie is available for a meeting today.
- No attachments, no URLs, no urgency, and no requests for credentials or payments.
- Both the sender and the SMTP server are internal assets.
- No indicators of phishing were found in the email.

**Endpoint analysis**
- John's machine: no suspicious activity found.
- Susie's machine (`172.16.17.5`): the endpoint agent status is "Agent Down", so process, terminal and network data are unavailable from the endpoint itself.
- Network logs show `chrome.exe` (parent process `explorer.exe`) sending a GET request to the URL below (destination `89.40.172.121`). The device action was **Blocked**.

  `hxxp://gavrilobtcapikey2884238984928[.]netsons[.]org/pianificazione[.]exe`

**Threat intelligence**
- VirusTotal: 2/93 vendors flagged the URL as malicious. The scan returned no network requests and a 0 B response, so the content could not be retrieved. The result is not conclusive.
- The domain has a random-looking name and is hosted on a free hosting service, and the file is an executable. These characteristics are suspicious.

Playbook check: no attachments or URLs in the email.

## 4. IOCs
| Type | Value | Notes |
|---|---|---|
| URL | `hxxp://gavrilobtcapikey2884238984928[.]netsons[.]org/pianificazione[.]exe` | Blocked executable download |
| Domain | `gavrilobtcapikey2884238984928[.]netsons[.]org` | Random-looking name, free hosting |
| IP | `89.40.172.121` | Destination of the blocked request |
| File | `pianificazione.exe` | Not retrieved, content unavailable |

## 5. Verdict
The **e-mail is legitimate** (false positive): it contains no malicious content.

A **separate suspicious event** was identified: an attempted executable download from `172.16.17.5` to a suspicious domain. It was blocked, so the file most likely never reached the host. No correlation with the email could be established, since the email has no link or attachment.

## 6. Containment and recommendations
- No containment is required for the email.
- Investigate how the download was triggered on `172.16.17.5`, since the endpoint agent was down and the host has no visibility.
- Restore the endpoint agent on that host.
- Block the domain and the IP on the proxy and firewall.
- Search for other hosts that contacted the same domain or IP.
