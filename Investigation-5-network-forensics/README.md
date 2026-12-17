# Investigation #5 — "Network Forensics Case"
 
> **Environment:** TryHackMe room: [Pressed](https://tryhackme.com/room/pressedroom)  
> **Status:** Completed  
> **Date analyzed:** 2026-12-16  
> **Analyst:** cmcclister  
> **Classification:** Malicious (lab scenario)

---

## Scope and methodology

**Scenario:** Analyze a packet capture from a reported intrusion, identify the sequence of network activity, and assess the likely objective.

**Evidence:** `traffic.pcapng` — approximately 4.1 MB. The supplied 32-character MD5 hash is `0d0027855661b4eb8a9d3c52eec370c7`; its algorithm and whether it was independently calculated are not specified.

**Tools:** Wireshark, `tshark`, and LibreOffice Basic.

**Scope:** This analysis is limited to the single PCAP provided in the TryHackMe room. It cannot independently confirm what ran on an endpoint or whether activity succeeded beyond what is visible in network traffic.

**Handling note:** Indicators and conclusions are lab-specific and should not be treated as verified threat intelligence.

**Method:** Reviewed service-specific traffic and relevant packet details, including DNS, HTTP, POP3, and SMTP. The attachment was extracted and inspected in the lab. Do not execute recovered files or macros outside an authorized, isolated analysis environment.

---

## PCAP observations

**Capture period:** May 11, 2025, 02:04:52–02:07:21 UTC  
**Packet count:** 6,745 packets  

The capture shows SMTP activity involving an email with an OpenDocument spreadsheet attachment, a short burst of failed POP3 authentication attempts, DNS lookups, and an HTTP request for `client.exe`. The attachment was reported to contain a macro that attempts to retrieve and launch that executable.

These observations support a suspicious email-and-download sequence. The PCAP alone does not establish whether a user opened the attachment, whether the macro executed, whether the executable ran successfully, or what occurred on the endpoint afterward.

**Confidence and caveats:** Packet-level observations are tied to the supplied capture and frame numbers below. It does not show whether the macro executed, whether `client.exe` ran, or who sent the email. Those points are inferences, not direct observations. IP addresses are redacted in the source material, limiting correlation. Capture timestamps are reported in UTC; the original time source and any clock skew have not been independently verified.

| Protocol | Observed use | Key frames | Summary |
|---|---|---|---|
| SMTP | Authenticated mail session and attachment delivery | 1912, 2882, 2909, 2921 | Successful `AUTH LOGIN` as an internal account, then an email with `sheet.ods` attached |
| POP3 | Password guessing | 210 frames | Repeated `PASS` attempts against two accounts, all rejected |
| HTTP | File download | 2962 | `GET /client.exe` with `User-Agent: curl/8.9.1` |

---

## Source and destination summary

| Source | Destination | Direction / role | Evidence | Notes |
|---|---|---|---|---|
| `10.13.44.[REDACTED]` | `10.10.86.[REDACTED]` | Lab host to internal host | 4,312 packets reported | Sent the SMTP `EHLO`, POP3 `PASS` attempts, and SMTP `DATA`. |
| `10.10.86.[REDACTED]` | `10.13.44.[REDACTED]` | Internal host to lab host | Frame 2962; HTTP | Internal host requests `/client.exe`. |
| `10.13.44.[REDACTED]` | `10.10.86.[REDACTED]` | Lab host to internal host | Frames 2670–2720 shown; POP3 | Numerous failed authentication attempts are reported. |
| `10.10.86.[REDACTED]` | `10.13.44.[REDACTED]` | Internal host to lab host | SMTP frames 1912, 2882, 2909, 2921 | SMTP service greeting and an email with an attachment are visible. |

A tshark query filtering for SYN-ACK responses from `10.10.86.[REDACTED]` returned ports 25, 110, 135, 139, 143, 445, 587, and 5985. This indicates which ports were open on the internal host. It does not, by itself, show which host initiated the probing.

---

## Protocol findings

| Protocol | Observation | Evidence | Assessment |
|---|---|---|---|
| DNS | PTR lookup and an A lookup for `update-mar.libreoffice.org`; the A query was retransmitted. The response includes a CNAME to `gimli.documentfoundation.org`. | Frames 2923, 2924, 2940 to 2942 | The retransmission is directly visible. The domain lookup alone does not establish malicious intent. |
| HTTP | File download | Frame 2962 | `GET /client.exe` with `User-Agent: curl/8.9.1` |
| POP3 | Password guessing | 210 displayed frames, 02:05:41–02:05:44 UTC | Repeated `PASS` attempts against two accounts, all rejected |
| SMTP | Authenticated mail session and attachment delivery | Frames 1912, 2882, 2909, and 2921 | Successful `AUTH LOGIN` as an internal account, then an email with `sheet.ods` attached |

---

## DNS details

| Time (UTC) | Client / responder | Query or response | Evidence | Notes |
|---|---|---|---|---|
| 02:06:12 | `10.10.86.[REDACTED]` | PTR query for `207.44.13.[REDACTED].in-addr.arpa` | Frame 2923 | Standard PTR query. |
| 02:06:12 | `10.0.0.[REDACTED]` → `10.10.86.[REDACTED]` | PTR response naming `ip-10-13-44-[REDACTED].eu-west-1.compute.internal` | Frame 2924 | Successful response reported in the notes. |
| 02:06:41 | `10.10.86.[REDACTED]` | A query for `update-mar.libreoffice.org` | Frame 2940 | Standard A query. |
| 02:06:41 | `10.10.86.[REDACTED]` | Retransmission of the A query | Frame 2941 | Wireshark marks this as a DNS query retransmission of frame 2940. |
| 02:06:41 | `10.0.0.[REDACTED]` → `10.10.86.[REDACTED]` | Response: CNAME to `gimli.documentfoundation.org`; A record `89.238.68.[REDACTED]` | Frame 2942 | The retransmission is a normal DNS event and is not evidence of malicious activity by itself. The LibreOffice domain is commonly used by LibreOffice's update check. Its timing just before the HTTP download is noteworthy, but it does not show a connection to the attacker's host. |

---

## HTTP details

| Time (UTC) | Source → destination | Request | Evidence | Notes |
|---|---|---|---|---|
| 02:06:42 | `10.10.86.[REDACTED]` → `10.13.44.[REDACTED]` | `GET /client.exe HTTP/1.1` | Frame 2962 | The request uses `curl/8.9.1`. The request alone does not confirm successful delivery or execution. |

The internal host requested an executable from the external host using curl. The macro contents (see SMTP) contain the matching command, which suggests the download was caused by the macro, but the PCAP does not show the macro running.

---

## POP3 details

| Time (UTC) | Source → destination | Evidence | Assessment |
|---|---|---|---|
| 02:05:41–02:05:44 | `10.13.44.[REDACTED]` → `10.10.86.[REDACTED]` | 210 | Repeated `USER` and `PASS` attempts against two internal accounts. Every attempt returned `-ERR Invalid user name or password`. No successful login was observed. |

---

## SMTP and attachment details

| Time (UTC) | Evidence | Observation |
|---|---|---|
| 02:04:59 | Frame 1912 | Server banner `220 pressed.thm ESMTP`. The 220 code means the service is ready. `ESMTP` indicates extended SMTP features. |
| 02:06:10 | Frame 2882 | Another SMTP greeting is reported. |
| 02:06:12 | Frame 2909 | `DATA` fragment. The email is from `hazel` to `smokey` with the subject "Re: Urgent!" and a `sheet.ods` attachment in base64. |
| 02:06:12 | Frame 2921 | Reassembled DATA containing the attachment. |

The message contains a spreadsheet attachment. I extracted the base64 attachment from frame 2909 and saved it as a `.ods` file. Opening it in LibreOffice and viewing the macro (`evil`) showed that it runs three shell commands: it downloads `client.exe` with curl to `C:\ProgramData`, writes a base64 string to the console, and launches the downloaded file. The macro code is not reproduced here.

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

| Time (UTC) | Event | Evidence | Confidence |
|---|---|---|---|
| 02:04:59 | SMTP greeting observed. | Frame 1912 | High for the greeting; authentication outcome not established by this frame alone. |
| 02:05:41–02:05:44 | Burst of POP3 credential attempts reported; screenshot shows server rejection responses. | 210 displayed frames; verify exact frame range | Medium pending verification of the complete exchange. |
| 02:06:10 | SMTP greeting observed again. | Frame 2882 | High for the greeting. |
| 02:06:12 | SMTP message with `sheet.ods` attachment is reassembled. | Frames 2909 and 2921 | High for message and attachment presence. |
| 02:06:12 | PTR query and response observed. | Frames 2923–2924 | High. |
| 02:06:41 | A query for `update-mar.libreoffice.org` is retransmitted and answered. | Frames 2940–2942 | High. |
| 02:06:42 | Internal host requests `/client.exe` over HTTP. | Frame 2962 | High for the request; delivery and execution are unconfirmed. |

Timestamps above use the UTC values in the supplied notes. The SMTP message headers also show a local timestamp with a UTC offset. Clock skew was not assessed.

---

## Indicators of compromise

These are **lab indicators**, not verified threat intelligence. Each should be validated before any operational use.

| Type | Indicator | Context / evidence | Confidence | Handling |
|---|---|---|---|---|
| Domain | `update-mar[.]libreoffice[.]org` | DNS A query and retransmission; frames 2940–2941 | Highd | Lab-only; a query does not establish maliciousness. |
| Domain | `gimli[.]documentfoundation[.]org` | CNAME in DNS response; frame 2942 | High | Lab-only; validate before any operational use. |
| IP address | `10.13.44[.]REDACTED` | Hosts `client.exe`, sent the authenticated SMTP session and POP3 attempts | Medium | Lab-only; validate before use. |
| URI | `/client.exe` | HTTP GET from the internal host; frame 2962 | High | Lab-only; delivery and execution not established. |
| File name | `sheet.ods` | SMTP attachment; frames 2909 and 2921 | High | File name alone is not a unique indicator. |

---

## Attack hypothesis

**Hypothesis:** An external host authenticated to the internal mail server as an internal user, sent a phishing email with a macro-enabled spreadsheet to another internal user, and the spreadsheet's macro then downloaded and launched `client.exe` on the victim.

- **Evidence supporting it:** The `AUTH LOGIN` success (frame 2909 area), the `sheet.ods` attachment that contains a macro, and the HTTP GET for `client.exe` (frame 2962) are all present in the capture. The POP3 guessing before the email shows a pattern of credential attacks.
- **Evidence against / alternatives:** The capture does not show whether the recipient opened the attachment, whether the macro executed, whether the HTTP response delivered the file, or whether the file ran. The POP3 activity could be unrelated or lab-generated.
- **Unknowns:** Whether the victim opened the attachment, whether the macro ran, how the SMTP credentials were obtained, and what `client.exe` did after execution. The PCAP does not contain endpoint logs.
- **Confidence:** Medium that the captured sequence is suspicious; low that the full endpoint attack chain succeeded, because the PCAP cannot establish execution.
- 
---

## MITRE ATT&CK mapping

| Tactic / technique | ID | Evidence from this case | Confidence / caveat |
|---|---|---|---|
| Initial Access: Phishing: Spearphishing Attachment | T1566.001 | Email with a macro-enabled `sheet.ods` attachment (frames 2909, 2921) | Medium. The attachment's contents were verified, but the recipient's interaction is not in the PCAP. |
| Initial Accesse: Valid Accounts | T1078 | Successful `AUTH LOGIN` as an internal account (frame 2909 area) | Medium. The credential source is unknown. |
| Execution: Command and Scripting Interpreter: Visual Basic | T1059.005 | Macro `evil` runs shell commands (decoded file) | Medium. Execution is inferred from the macro contents and the follow-on download. |
| Execution: User Execution: Malicious File | T1204.002 | A user is needed to open the attachment | Low. Not directly observed. |
| Credential Access: Brute Force: Password Guessing | T1110.001 | 210 POP3 frames with rejected `PASS` attempts | High for the activity. Results were all failures. |
| Discovery: Network Service Discovery | T1046 | SYN-ACK responses from the internal host on several ports | Low. The scanning source is not confirmed. |
| Command and Control: Ingress Tool Transfer | T1105 | `GET /client.exe` via curl (frame 2962) | High for the transfer. |

---

## Determination

**Assessment:** Likely malicious activity (within the lab scenario).

**Rationale:** The strongest evidence is the combination of a successful authenticated email, a macro-enabled attachment, and a download of `client.exe` from the same external host that connected to the mail server. The limitations are that macro execution and file execution are not visible in the PCAP.

**What would change this assessment:** Endpoint process and file telemetry; the full HTTP response and extracted-file hash; mail-server delivery and authentication logs; proxy, firewall, DNS, and authentication records; and evidence of user interaction or macro execution.

---

## Recommended containment and validation

For a real environment, coordinate any response with the incident-response process and act only with authorization.

- Validate the affected asset, the complete PCAP, and the reported source/destination directions.
- Review endpoint telemetry for the attachment, macro activity, file creation, and process execution.
- If compromise is confirmed and authorized, isolate or restrict the affected host using established procedures.
- Preserve the PCAP and relevant logs with timestamps and integrity checks.
- Review related DNS, proxy, firewall, email, and authentication telemetry to determine scope.
- Document approvals, response actions, and recovery checks.
- Do not broadly block a single lab indicator without independent validation.

---

## Lessons learned

- **Analysis skills practiced:** Identifying suspicious hosts and network patterns, analyzing traffic per service in chronological order, filtering service-specific traffic (SMTP, POP3, HTTP, DNS), extracting and safely reviewing an attachment, building a timeline, and correlating artifacts to reconstruct the attack chain.
- **What went well:** The investigation records relevant frame numbers and links the attachment inspection to a later HTTP request.
- **What I would improve:** Recheck source/destination direction, frame ranges, authentication responses, complete HTTP transfer details, and timestamp consistency directly against the PCAP. Record the exact commands or Wireshark filters used.
- **Follow-up practice:** SIEM triage and a Splunk investigation using appropriately sanitized lab data.

---

## Appendix: reproducibility and evidence notes

- **PCAP hash:** `0d0027855661b4eb8a9d3c52eec370c7`.
- **Reported file size:** Approximately 4.1 MB
- **Reported hash:** `0d0027855661b4eb8a9d3c52eec370c7` — MD5 algorithm.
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
