# Network Forensics Case — TryHackMe: Pressed

> **Investigation:** #5 — Network Forensics Case  
> **Environment:** TryHackMe room: [Pressed](https://tryhackme.com/room/pressedroom)  
> **Status:** Completed  
> **Date analyzed:** 2026-12-16  
> **Analyst:** cmcclister

---

## Scope and methodology

The scenario describes a full-scale intrusion captured in a single PCAP. The goal was to identify how the attacker gained access, reconstruct the sequence of activity, and determine the final impact. The analysis covers only the evidence in `traffic.pcapng` (4.1 MB, MD5 `0d0027855661b4eb8a9d3c52eec370c7`, to be verified locally). Indicators are lab-only and are not confirmed malicious outside this exercise.

- **Tools:** Wireshark, tshark, LibreOffice Basic (to view the macro inside the decoded spreadsheet)

---

## PCAP observations

The capture is short and covers a single intrusion sequence. Facts observed directly in Wireshark or tshark are listed first, followed by interpretations.

- **Capture duration:** May 11, 2025, 02:04:52 to 02:07:21 UTC
- **Packets:** 6745 (confirmed in the Wireshark status bar)
- **Observed:** A client at `10.13.44.[REDACTED]` connected to a mail server at `10.10.86.[REDACTED]` on SMTP, POP3, and HTTP, and the internal host made DNS queries.
- **Interpretation:** The external host appears to be the attacker-side system, and the internal host is the victim. This depends on the lab context.
- **Confidence and caveats:** The PCAP shows network sessions and file transfer requests. It does not show whether the macro executed, whether `client.exe` ran, or who sent the email. Those points are inferences, not direct observations.

| Protocol | Observed use | Key frames | Summary |
|---|---|---|---|
| SMTP | Authenticated mail session and attachment delivery | 1912, 2882, 2909, 2921 | Successful `AUTH LOGIN` as an internal account, then an email with `sheet.ods` attached |
| POP3 | Password guessing | 2670 to 2721 (210 frames) | Repeated `PASS` attempts against two accounts, all rejected |
| DNS | Name resolution | 2923, 2924, 2940 to 2942 | Reverse lookup, then a lookup for `update-mar.libreoffice.org` with a retransmission |
| HTTP | File download | 2962 | `GET /client.exe` with `User-Agent: curl/8.9.1` |

---

## Source and destination IPs

| Source IP | Destination IP | Direction / role | Packets or bytes | Notes |
|---|---|---|---|---|
| `10.13.44.[REDACTED]` | `10.10.86.[REDACTED]` | External client → internal server | 6745 total capture packets (per-pair count to be verified) | Sent the SMTP `EHLO`, POP3 `PASS` attempts, and SMTP `DATA`. Also hosts `client.exe` for the victim's HTTP request. |
| `10.10.86.[REDACTED]` | `10.13.44.[REDACTED]` | Internal host → external host | To be verified | Sent the HTTP `GET /client.exe` (frame 2962). |

A tshark query filtering for SYN-ACK responses from `10.10.86.[REDACTED]` returned ports 25, 110, 135, 139, 143, 445, 587, and 5985. This indicates which ports were open on the internal host. It does not, by itself, show which host initiated the probing.

---

## DNS

- **Frame 2923 (02:06:12 UTC):** Reverse (PTR) query from the internal host.
- **Frame 2924 (02:06:12 UTC):** Reply from the resolver at `10.0.0.[REDACTED]`, returning `ip-10-13-44-[REDACTED].eu-west-1.compute.internal`.
- **Frames 2940 to 2942 (02:06:41 UTC):** A query for `update-mar.libreoffice.org` from the internal host. Frame 2941 is a retransmission flagged as a Warning. Frame 2942 returns a CNAME to `gimli.documentfoundation.org`.

**Interpretation:** The retransmission is a normal DNS event and is not evidence of malicious activity by itself. The LibreOffice domain is commonly used by LibreOffice's update check. Its timing just before the HTTP download is noteworthy, but it does not show a connection to the attacker's host.

---

## HTTP

| Time (UTC) | Source → destination | Host / URI | Method / status | Notable details |
|---|---|---|---|---|
| 02:06:42 | `10.10.86.[REDACTED]` → `10.13.44.[REDACTED]` | `http://10.13.44.[REDACTED]/client.exe` | GET / response to be confirmed | `User-Agent: curl/8.9.1`. Frame 2962. |

The internal host requested an executable from the external host using curl. The macro contents (see SMTP) contain the matching command, which suggests the download was caused by the macro, but the PCAP does not show the macro running.

---

## POP3

| Time (UTC) | Source → destination | Frame count | Notable details |
|---|---|---|---|
| 02:05:41 to 02:05:44 | `10.13.44.[REDACTED]` → `10.10.86.[REDACTED]` | 210 | Repeated `USER` and `PASS` attempts against two internal accounts. Every attempt returned `-ERR Invalid user name or password`. No successful login was observed. |

---

## SMTP

| Time (UTC) | Source → destination | Frame | Notable details |
|---|---|---|---|
| 02:04:59 | `10.10.86.[REDACTED]` → `10.13.44.[REDACTED]` | 1912 | Server banner `220 pressed.thm ESMTP`. The 220 code means the service is ready. `ESMTP` indicates extended SMTP features. |
| 02:05:50 (header) | `10.13.44.[REDACTED]` → `10.10.86.[REDACTED]` | Auth frames | `AUTH LOGIN` followed by `235 authenticated`, so the session successfully authenticated as an internal account. |
| 02:06:10 | `10.10.86.[REDACTED]` → `10.13.44.[REDACTED]` | 2882 | Second `220` banner, which begins the mail transaction. |
| 02:06:12 | `10.13.44.[REDACTED]` → `10.10.86.[REDACTED]` | 2909 | `DATA` fragment. The email is from `hazel` to `smokey` with the subject "Re: Urgent!" and a `sheet.ods` attachment in base64. |
| 02:06:12 | `10.13.44.[REDACTED]` → `10.10.86.[REDACTED]` | 2921 | Reassembled DATA containing the attachment. |

**Interpretation:** The email was sent from an account that authenticated successfully, not from a spoofed sender. How the credentials were obtained is unknown. The POP3 attempts earlier in the capture did not succeed, so the PCAP does not show where the credentials came from.

I extracted the base64 attachment from frame 2909 and saved it as a `.ods` file. Opening it in LibreOffice and viewing the macro (`evil`) showed that it runs three shell commands: it downloads `client.exe` with curl to `C:\ProgramData`, writes a base64 string to the console, and launches the downloaded file. The macro code is not reproduced here.

---

## Suspicious connections

| Connection | Why it merits review | Supporting evidence | Benign explanations considered |
|---|---|---|---|
| `10.13.44.[REDACTED]:random → 10.10.86.[REDACTED]:25` (SMTP) | Authenticated session followed by delivery of a macro-enabled attachment | Frames 1912 to 2921, `AUTH LOGIN` success, `sheet.ods` payload | A legitimate internal user sending a file from an outside location |
| `10.13.44.[REDACTED]:random → 10.10.86.[REDACTED]:110` (POP3) | Many failed logins in a short period | 210 frames, all rejected | A user mistyping passwords (unlikely at this volume) |
| `10.10.86.[REDACTED]:random → 10.13.44.[REDACTED]:80` (HTTP) | Executable downloaded from an external host to an internal host | Frame 2962, `GET /client.exe` with curl | An approved software installer. The file name and the macro make this unlikely. |

"Suspicious" is used here as a triage label. The PCAP supports the sequence but does not prove that the file was executed.

---

## Timeline

Times are UTC as shown in Wireshark's UTC arrival times. The email's `Date` header says `-0400`, which equals 02:05:50 UTC, so it matches the capture clock. Clock skew is not a concern for this ordering, but it should be confirmed on a live system.

| Time (UTC) | Event | Evidence | Confidence |
|---|---|---|---|
| 02:04:52 | Capture begins | Capture metadata | High |
| 02:04:59 | SMTP banner from the internal server | Frame 1912 | High |
| 02:05:41 to 02:05:44 | POP3 password guessing against two accounts, all rejected | 210 frames | High |
| 02:05:50 | Email `Date` header written by the client | Frame 2909 header | High |
| 02:06:10 | Second SMTP banner | Frame 2882 | High |
| 02:06:12 | Email with `sheet.ods` sent from the authenticated account | Frames 2909, 2921 | High |
| 02:06:12 | Reverse DNS lookup from the internal host | Frames 2923, 2924 | High |
| 02:06:41 | DNS lookup for the LibreOffice domain, with a retransmission | Frames 2940 to 2942 | High |
| 02:06:42 | Internal host requests `client.exe` over HTTP | Frame 2962 | High |
| Not captured | Victim opens the spreadsheet and the macro runs | Macro content only | Low to Medium |
| 02:07:21 | Capture ends | Capture metadata | High |

---

## IOC table

These are lab indicators, not verified threat intelligence. Each should be validated before any operational use.

| Type | Indicator | Context / evidence | Confidence | Handling |
|---|---|---|---|---|
| IP address | `10.13.44[.]REDACTED` | Hosts `client.exe`, sent the authenticated SMTP session and POP3 attempts | Medium | Lab-only; validate before use |
| File name | `client.exe` | HTTP GET in frame 2962; referenced by the macro | Medium | Lab-only; hash the file before sharing |
| File name | `sheet.ods` | Attachment in frames 2909 and 2921 | High | Lab-only |
| Account | `hazel@pressed[.]thm` | Authenticated SMTP sender | Medium | Internal lab account; do not publish the credential |
| Domain | `update-mar[.]libreoffice[.]org` | DNS lookup in frames 2940 to 2942 | Low | Likely benign; excluded from blocking recommendations |

---

## Attack hypothesis

**Hypothesis:** An external host authenticated to the internal mail server as an internal user, sent a phishing email with a macro-enabled spreadsheet to another internal user, and the spreadsheet's macro then downloaded and launched `client.exe` on the victim.

- **Evidence supporting it:** The `AUTH LOGIN` success (frame 2909 area), the `sheet.ods` attachment that contains a macro, and the HTTP GET for `client.exe` (frame 2962) are all present in the capture. The POP3 guessing before the email shows a pattern of credential attacks.
- **Evidence against / alternative explanations:** The email could have been forwarded or sent by a legitimate user, and the macro may not have run. The download could have come from a legitimate installer, although the file name and macro make that unlikely.
- **Unknowns:** Whether the victim opened the attachment, whether the macro ran, how the SMTP credentials were obtained, and what `client.exe` did after execution. The PCAP does not contain endpoint logs.
- **Confidence:** Medium-High for the network sequence. Medium for macro execution, which is inferred.

---

## MITRE ATT&CK mapping

| Tactic / technique | ID | Evidence from this case | Confidence / caveat |
|---|---|---|---|
| Initial Access: Phishing: Spearphishing Attachment | T1566.001 | Email with a macro-enabled `sheet.ods` attachment (frames 2909, 2921) | Medium. The attachment's contents were verified, but the recipient's interaction is not in the PCAP. |
| Execution: Visual Basic | T1059.005 | Macro `evil` runs shell commands (decoded file) | Medium. Execution is inferred from the macro contents and the follow-on download. |
| Execution: User Execution: Malicious File | T1204.002 | A user is needed to open the attachment | Low. Not directly observed. |
| Command and Control: Ingress Tool Transfer | T1105 | `GET /client.exe` via curl (frame 2962) | High for the transfer. |
| Credential Access: Brute Force: Password Guessing | T1110.001 | 210 POP3 frames with rejected `PASS` attempts | High for the activity. Results were all failures. |
| Initial Access / Persistence: Valid Accounts | T1078 | Successful `AUTH LOGIN` as an internal account (frame 2909 area) | Medium. The credential source is unknown. |
| Discovery: Network Service Discovery | T1046 | SYN-ACK responses from the internal host on several ports | Low. The scanning source is not confirmed. |

---

## Determination

**Assessment:** Likely malicious activity (within the lab scenario).

**Rationale:** The strongest evidence is the combination of a successful authenticated email, a macro-enabled attachment, and a download of `client.exe` from the same external host that connected to the mail server. The limitations are that macro execution and file execution are not visible in the PCAP.

**What would change this assessment:** Endpoint logs from the victim host (process creation, Office macro events, file creation under `C:\ProgramData`), mail server logs showing the authentication and message delivery, DNS and proxy logs, and firewall records confirming the file transfer.

---

## Recommended containment

For a real environment, these steps would be coordinated with the incident-response process. In this lab, they are described conceptually.

- Validate the affected hosts and the authenticated mail session against mail server and endpoint telemetry.
- If confirmed and authorized, restrict the victim host and disable the compromised mail account using established procedures.
- Preserve the PCAP and related logs with timestamps and integrity checks (hash values).
- Review related email, DNS, proxy, and endpoint records to determine whether other users received the same attachment.
- Document approvals, actions, and recovery checks.

Avoid recommending a broad block based on the single domain or IP address in this case, because the domain appears to be benign and the IP is a lab indicator.

---

## Lessons learned

- **Analysis skills practiced:** Identifying suspicious hosts and network patterns, analyzing traffic per service in chronological order, filtering service-specific traffic (SMTP, POP3, HTTP, DNS), extracting and safely reviewing an attachment, building a timeline, and correlating artifacts to reconstruct the attack chain.
- **What went well:** [Describe a specific practice, such as correlating the email `Date` header with the capture clock to confirm timestamps.]
- **What I would improve:** [Describe a concrete next step, such as verifying every frame count with a display filter before recording it.]
- **Follow-up practice:** SIEM triage and Splunk investigation.

---

## Appendix: reproducibility and evidence notes

- **PCAP hash:** `0d0027855661b4eb8a9d3c52eec370c7`.
- **Useful filters:**
  - `tshark -r traffic.pcapng -Y "pop" ` (POP3 traffic)
  - `tshark -r traffic.pcapng -Y "dns"` (DNS traffic)
  - `tshark -r traffic.pcapng -Y "http"` (HTTP requests)
  - `tshark -r traffic.pcapng -Y "ip.src == 10.10.86.[REDACTED] && tcp.flags.syn==1 && tcp.flags.ack==1" -T fields -e tcp.srcport | sort -n | uniq` (open ports on the internal host)
- **Screenshots:** 
  - [Frame 2962 HTTP request](Image_01.png)
  - [tshark SYN-ACK port list](Image_02.png)
  - [DNS retransmission, frame 2941](Image_03.png)
  - [POP3 failures](Image_04.png)
  - [SMTP DATA frame](Image_05.png)
  - [Decoded SMTP session](Image_06.png)
  - [Macro in LibreOffice Basic](Image_07.png)

---

## References

- [TryHackMe: Pressed](https://tryhackme.com/room/pressedroom)
- [MITRE ATT&CK](https://attack.mitre.org/) (for the techniques listed above)
- [Wireshark display filter reference](https://www.wireshark.org/docs/dfref/)
