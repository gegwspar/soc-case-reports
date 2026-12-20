# Phishing URL and Compromised Host — SOC141

| Field | Value |
|---|---|
| Alert event time | 2021-03-22 21:23 (UTC+3) |
| Date investigated | 2026-11-18 |
| Category | Phishing |
| Severity | High |
| Verdict | True Positive |
| MITRE ATT&CK | T1566.002 — Spearphishing Link; T1218.011 — Rundll32 |

## 1. Alert summary
Rule "SOC141 - Phishing URL Detected" (EventID 86). User `ellie` on host `EmilyComp` (`172.16.17.49`) requested a URL on `mogagrocol[.]ru` (`91.189.114.8`) containing her email address as a parameter, a pattern typical of credential phishing. The proxy action was **Allowed**. Endpoint evidence showed the host had already been compromised weeks earlier.

Requested URL (defanged):
`hxxp://mogagrocol[.]ru/wp-content/plugins/akismet/fv/index.php?email=ellie@letsdefend[.]io`

## 2. Timeline
| Time | Event |
|---|---|
| 2021-02-14 12:12 | `rundll32.exe` runs a remote script, `KBDYAK.exe` is executed, host connects to `67.68.210.95` and `162.241.242.173:8080` |
| 2021-03-22 21:23 (UTC+3) | User requests the phishing URL, proxy allows it (alert triggered) |

## 3. Investigation
1. **Terminal history (2021-02-14 12:12):** `rundll32.exe` was used with `javascript:` and `RunHTMLApplication` to load a remote script from `ru-uid-507352920[.]pp[.]ru`. This is a living-off-the-land technique: it runs a remote script without a file for the antivirus to scan.
2. **Processes:** `KBDYAK.exe` was executed (MD5 `a4513379dad5233afa402cc56a8b9222`). On VirusTotal it appears as `TestDigitalControl.EXE` (SHA256 `ccd380ea868ffad4f960d7455fecf88c2ac3550001bbb6c21c31ae70b3bbf4f6`), 60/70 detections, tagged spreader and debug-evasion.
3. **Network:** on 2021-02-14 the host connected through the proxy to `67.68.210.95:80` and `162.241.242.173:8080`. The connection to `67.68.210.95` is at 12:12, the same minute as the `rundll32` command (the tools display different time zones).
4. `67.68.210.95` is flagged malicious by several vendors, has thousands of malicious communicating files (some named after Emotet), and the sample contacts it in sandbox analysis.
5. The URL on `162.241.242.173:8080` is flagged malicious (13/92) and was reported as hosting an Emotet C2 panel.
6. `ru-uid-507352920[.]pp[.]ru` currently resolves to `194.226.41.11` (no detections). It is an IOC based on the command, not on its reputation.
7. No browser history or emails were found for February/March 2021, so the **initial infection vector was not identified**.
8. Only `EmilyComp` contacted `91.189.114.8`, `67.68.210.95` and `162.241.242.173`. No connections to other internal hosts were observed, despite the sample's spreader tag.

Playbook checks: URL accessed by the user, URL analyzed as malicious.

## 4. IOCs
| Type | Value | Notes |
|---|---|---|
| URL | `hxxp://mogagrocol[.]ru/wp-content/plugins/akismet/fv/index.php?email=ellie@letsdefend[.]io` | Phishing URL |
| Domain | `mogagrocol[.]ru` | Phishing domain |
| IP | `91.189.114.8` | Resolves from the phishing domain |
| Domain | `ru-uid-507352920[.]pp[.]ru` | Hosted the remote script (from command line) |
| IP | `194.226.41.11` | Current resolution of the domain above, no detections |
| File | `KBDYAK.exe` | MD5 `a4513379dad5233afa402cc56a8b9222` |
| SHA256 | `ccd380ea868ffad4f960d7455fecf88c2ac3550001bbb6c21c31ae70b3bbf4f6` | `TestDigitalControl.EXE`, 60/70 on VirusTotal |
| IP | `67.68.210.95` | Malicious, Emotet-associated |
| IP:Port | `162.241.242.173:8080` | Emotet C2 panel reported, 13/92 |

## 5. Verdict
**True Positive.** The user accessed the phishing URL (allowed by the proxy) and `EmilyComp` is compromised by `KBDYAK.exe` / `TestDigitalControl.EXE`, which communicated with Emotet-associated infrastructure. The February and March events are possibly related, but this is not confirmed.

## 6. Containment and recommendations
**Actions taken**
- Isolated `EmilyComp` from the network.
- Added all IOCs to the case as artifacts.

**Recommendations**
- Block the phishing domain, the IPs and the file hashes on the proxy, firewall and EDR.
- Reset the credentials of the affected user, since the URL targets credential theft.
- Reimage the compromised host.
- Hunt for the same IOCs on other hosts and review how the host was compromised in February.

## 7. Limitations
- Initial infection vector not identified.
- Exact execution time of `KBDYAK.exe` unavailable.
- Scope limited to the available logs.
