# Network Forensics Case — TryHackMe: Pressed

> **Investigation:** #5 — Network Forensics Case  
> **Environment:** TryHackMe room: [Pressed](https://tryhackme.com/room/pressedroom)  
> **Status:** Completed  
> **Date analyzed:** 2026-12-16  
> **Analyst:** cmcclister

## Scope and methodology

**Scenario:** Analyze a packet capture from a reported intrusion, identify the sequence of network activity, and assess the likely objective.

**Evidence:** `traffic.pcapng` — approximately 4.1 MB. The supplied 32-character MD5 hash is `0d0027855661b4eb8a9d3c52eec370c7`; its algorithm and whether it was independently calculated are not specified.

**Tools:** Wireshark, `tshark`, and LibreOffice Basic.

**Scope:** This analysis is limited to the single PCAP provided in the TryHackMe room. It cannot independently confirm what ran on an endpoint or whether activity succeeded beyond what is visible in network traffic.

**Handling note:** Indicators and conclusions are lab-specific and should not be treated as verified threat intelligence.

**Method:** Reviewed service-specific traffic and relevant packet details, including DNS, HTTP, POP3, and SMTP. The attachment was extracted and inspected in the lab. Do not execute recovered files or macros outside an authorized, isolated analysis environment.

## PCAP observations

**Capture period:** May 11, 2025, 02:04:52–02:07:21 UTC  
**Packet count:** 6,745 packets  

The capture shows SMTP activity involving an email with an OpenDocument spreadsheet attachment, a short burst of failed POP3 authentication attempts, DNS lookups, and an HTTP request for `client.exe`. The attachment was reported to contain a macro that attempts to retrieve and launch that executable.

These observations support a suspicious email-and-download sequence. The PCAP alone does not establish whether a user opened the attachment, whether the macro executed, whether the executable ran successfully, or what occurred on the endpoint afterward.

**Confidence and caveats:** Packet-level observations are tied to the supplied capture and frame numbers below. IP addresses are redacted in the source material, limiting correlation. Capture timestamps are reported in UTC; the original time source and any clock skew have not been independently verified.

## Source and destination summary

| Source | Destination | Direction / role | Evidence | Notes |
|---|---|---|---|---|
| `10.13.44.[REDACTED]` | `10.10.86.[REDACTED]` | Lab host to internal host | 4,312 packets reported | The notes describe SYN requests to multiple ports. The source IP summary and the screenshot’s displayed filter appear inconsistent about which host initiated the scans. Verify the direction, destination ports, and packet count against the PCAP before publishing this as a finding. |
| `10.10.86.[REDACTED]` | `10.13.44.[REDACTED]` | Internal host to lab host | Frame 2962; HTTP | Internal host requests `/client.exe`. |
| `10.13.44.[REDACTED]` | `10.10.86.[REDACTED]` | Lab host to internal host | Frames 2670–2720 shown; POP3 | Numerous failed authentication attempts are reported. |
| `10.10.86.[REDACTED]` | `10.13.44.[REDACTED]` | Internal host to lab host | SMTP frames 1912, 2882, 2909, 2921 | SMTP service greeting and an email with an attachment are visible. |

Internal/external labels are based on the lab notes and redacted addressing. Confirm them against the room context before treating them as independently established.

## Protocol findings

| Protocol | Observation | Evidence | Assessment |
|---|---|---|---|
| DNS | PTR lookup and an A lookup for `update-mar.libreoffice.org`; the A query was retransmitted. The response includes a CNAME to `gimli.documentfoundation.org`. | Frames 2923–2942 | The retransmission is directly visible. The domain lookup alone does not establish malicious intent. |
| HTTP | Internal host sends `GET /client.exe` to the lab host. The request shows `curl/8.9.1`. | Frame 2962 | A request is visible. Confirm from the response packets whether the file was actually returned and how many bytes were transferred. |
| POP3 | Repeated credential attempts against two accounts are reported as failing. | 210 displayed frames, 02:05:41–02:05:44 UTC, according to the notes | The screenshot shows repeated `PASS` attempts and server error responses. Verify the complete frame range, account count, and whether every attempt failed. |
| SMTP | SMTP greetings, an authentication exchange, and a message with an attached `sheet.ods` file are reported. | Frames 1912, 2882, 2909, and 2921 | The message and attachment are visible in the capture. The notes report successful authentication; verify the client/server direction and exact frame containing the success response. |

## DNS details

| Time (UTC) | Client / responder | Query or response | Evidence | Notes |
|---|---|---|---|---|
| 02:06:12 | `10.10.86.[REDACTED]` | PTR query for `207.44.13.[REDACTED].in-addr.arpa` | Frame 2923 | Standard PTR query. |
| 02:06:12 | `10.0.0.[REDACTED]` → `10.10.86.[REDACTED]` | PTR response naming `ip-10-13-44-[REDACTED].eu-west-1.compute.internal` | Frame 2924 | Successful response reported in the notes. |
| 02:06:41 | `10.10.86.[REDACTED]` | A query for `update-mar.libreoffice.org` | Frame 2940 | Standard A query. |
| 02:06:41 | `10.10.86.[REDACTED]` | Retransmission of the A query | Frame 2941 | Wireshark marks this as a DNS query retransmission of frame 2940. |
| 02:06:41 | `10.0.0.[REDACTED]` → `10.10.86.[REDACTED]` | Response: CNAME to `gimli.documentfoundation.org`; A record `89.238.68.[REDACTED]` | Frame 2942 | Verify the complete address from the original PCAP if it is needed for the report. |

## HTTP details

| Time (UTC) | Source → destination | Request | Evidence | Notes |
|---|---|---|---|---|
| 02:06:42 | `10.10.86.[REDACTED]` → `10.13.44.[REDACTED]` | `GET /client.exe HTTP/1.1` | Frame 2962 | The request uses `curl/8.9.1`. The request alone does not confirm successful delivery or execution. |

## POP3 details

| Time (UTC) | Source → destination | Evidence | Assessment |
|---|---|---|---|
| 02:05:41–02:05:44 | `10.13.44.[REDACTED]` → `10.10.86.[REDACTED]` | 210 displayed frames, as reported in the notes | Repeated password attempts are shown in the screenshot. The server appears to reject attempts; confirm the full range and all responses in the PCAP. |

## SMTP and attachment details

| Time (UTC) | Evidence | Observation |
|---|---|---|
| 02:04:59 | Frame 1912 | SMTP greeting: `220 pressed.thm ESMTP`. A service greeting indicates that the server is ready; it does not by itself establish authentication or message delivery. |
| 02:06:10 | Frame 2882 | Another SMTP greeting is reported. |
| 02:06:12 | Frame 2909 | SMTP `DATA` fragment; the message is reassembled in frame 2921. The message includes an attachment named `sheet.ods`. |
| 02:06:12 | Frame 2921 | Reassembled message reported with subject `Re: Urgent!`, sender `hazel@pressed.thm`, and recipient `smokey@pressed.thm`. |

The message contains a spreadsheet attachment. The lab notes report that inspection of the attachment revealed a macro named `evil`. Its reported behavior is to invoke a command-line download of `client.exe` to a local program-data directory, print a hard-coded Base64 string, and attempt to launch the downloaded file.

This is evidence of what the macro is written to do—not evidence that the macro ran or that the executable successfully executed. Avoid publishing recovered credentials, secrets, or runnable malware content.

## Suspicious connections

| Connection | Why it merits review | Supporting evidence | Benign explanations / uncertainty |
|---|---|---|---|
| `10.10.86.[REDACTED]` → `10.13.44.[REDACTED]` over HTTP | The internal host requests an executable after the attachment’s reported macro behavior describes a download. | Frame 2962; attachment reassembled in frame 2921 | The PCAP shows a request, not proof of delivery, user execution, or malicious intent in a real environment. |
| `10.13.44.[REDACTED]` → `10.10.86.[REDACTED]` over POP3 | Repeated authentication attempts are reported within a short interval. | 210 displayed frames, 02:05:41–02:05:44 UTC | Verify the complete exchange and whether all attempts failed. Lab-generated activity is possible. |
| SMTP message from `hazel@pressed.thm` to `smokey@pressed.thm` with `sheet.ods` | The attachment is reported to contain a macro that attempts to retrieve and launch an executable. | Frames 2909 and 2921; attachment inspection described in the lab notes | The PCAP shows the message and attachment. It does not prove the recipient opened it or that the macro ran. |

“Suspicious” here is a triage label, not proof of compromise.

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

Timestamps above use the UTC values in the supplied notes. The SMTP message headers also show a local timestamp with a UTC offset; verify the relationship between packet timestamps and message-header timestamps before using them to establish fine-grained ordering. Clock skew was not assessed.

## Indicators of compromise

These are **lab indicators**, not verified threat intelligence. Redacted values are retained as supplied.

| Type | Indicator | Context / evidence | Confidence | Handling |
|---|---|---|---|---|
| Domain | `update-mar[.]libreoffice[.]org` | DNS A query and retransmission; frames 2940–2941 | High that it was queried | Lab-only; a query does not establish maliciousness. |
| Domain | `gimli[.]documentfoundation[.]org` | CNAME in DNS response; frame 2942 | High that it appeared in the response | Lab-only; validate before any operational use. |
| IP address | `89.238.68.[REDACTED]` | A record reported in DNS response; frame 2942 | High that the redacted address was reported | Incomplete indicator; recover the full value from the PCAP only if appropriate to publish. |
| URI | `/client.exe` | HTTP GET from the internal host; frame 2962 | High for the request | Lab-only; delivery and execution not established. |
| File name | `sheet.ods` | SMTP attachment; frames 2909 and 2921 | High | File name alone is not a unique indicator. |

Do not publish credentials, decoded secrets, or sensitive personal information.

## Attack hypothesis

**Hypothesis:** The capture is consistent with an email-delivered spreadsheet intended to prompt retrieval and execution of an executable. The reported failed POP3 attempts may be related activity, but their relationship to the email and download is not established.

- **Evidence supporting it:** SMTP message with `sheet.ods`; reported macro behavior that attempts a download and launch; subsequent HTTP request for `/client.exe`.
- **Evidence against / alternatives:** The capture does not show whether the recipient opened the attachment, whether the macro executed, whether the HTTP response delivered the file, or whether the file ran. The POP3 activity could be unrelated or lab-generated.
- **Unknowns:** Endpoint execution and persistence; user interaction; full HTTP response and file hash; whether the reported SMTP authentication was necessary to send the message; relationship between POP3 attempts and the attachment.
- **Confidence:** Medium that the captured sequence is suspicious; low that the full endpoint attack chain succeeded, because the PCAP cannot establish execution.

## MITRE ATT&CK mapping

| Tactic / technique | ID | Evidence from this case | Confidence / caveat |
|---|---|---|---|
| Phishing: Spearphishing Attachment | T1566.001 | SMTP message includes a spreadsheet attachment; frames 2909 and 2921. | Tentative. The attachment and message are observed, but the PCAP alone does not establish delivery to a victim’s inbox, user interaction, or malicious intent outside the lab. |

No additional technique is confidently mapped from the available network evidence. In particular, the HTTP request alone does not prove successful tool transfer or execution.

## Determination

**Assessment:** Likely malicious activity in the context of this lab; endpoint compromise is not confirmed.

**Rationale:** The strongest evidence is the combination of an email attachment reported to contain a download-and-launch macro and a subsequent HTTP request for the named executable. The capture does not prove that the attachment was opened, the macro ran, the executable was successfully downloaded, or the file executed. The reported POP3 attempts should be verified and correlated before being attributed to the same activity.

**What would change this assessment:** Endpoint process and file telemetry; the full HTTP response and extracted-file hash; mail-server delivery and authentication logs; proxy, firewall, DNS, and authentication records; and evidence of user interaction or macro execution.

## Recommended containment and validation

For a real environment, coordinate any response with the incident-response process and act only with authorization.

- Validate the affected asset, the complete PCAP, and the reported source/destination directions.
- Review endpoint telemetry for the attachment, macro activity, file creation, and process execution.
- If compromise is confirmed and authorized, isolate or restrict the affected host using established procedures.
- Preserve the PCAP and relevant logs with timestamps and integrity checks.
- Review related DNS, proxy, firewall, email, and authentication telemetry to determine scope.
- Document approvals, response actions, and recovery checks.
- Do not broadly block a single lab indicator without independent validation.

## Lessons learned

- **Analysis skills practiced:** Service-specific packet analysis; SMTP and POP3 review; DNS and HTTP correlation; attachment inspection; timeline construction; and distinguishing direct observations from hypotheses.
- **What went well:** The investigation records relevant frame numbers and links the attachment inspection to a later HTTP request.
- **What I would improve:** Recheck source/destination direction, frame ranges, authentication responses, complete HTTP transfer details, and timestamp consistency directly against the PCAP. Record the exact commands or Wireshark filters used.
- **Follow-up practice:** SIEM triage and a Splunk investigation using appropriately sanitized lab data.

## Appendix: reproducibility and evidence notes

- **PCAP file:** `traffic.pcapng`
- **Reported file size:** Approximately 4.1 MB
- **Reported hash:** `0d0027855661b4eb8a9d3c52eec370c7` — MD5 algorithm.
- **Useful filters / queries:** Tshark command `tshark -r traffic.pcapng -Y "ip.src == 10.10.86.[REDACTED] && tcp.flags.syn==1 && tcp.flags.ack==1" -T fields -e tcp.srcport | sort -n | uniq`. Wireshark commands `ip.src == 10.13.44.[REDACTED]`, `pop`, `smtp`, and `tcp.stream eq 1205`.
- **Screenshots:** 
  - [Frame 2962 HTTP request](Image_01.png)
  - [tshark SYN-ACK port list](Image_02.png)
  - [DNS retransmission, frame 2941](Image_03.png)
  - [POP3 failures](Image_04.png)
  - [SMTP DATA frame](Image_05.png)
  - [Decoded SMTP session](Image_06.png)
  - [Macro in LibreOffice Basic](Image_07.png)

## References

- [TryHackMe: Pressed](https://tryhackme.com/room/pressedroom)
- [MITRE ATT&CK](https://attack.mitre.org/) (for the techniques listed above)
- [Wireshark display filter reference](https://www.wireshark.org/docs/dfref/)