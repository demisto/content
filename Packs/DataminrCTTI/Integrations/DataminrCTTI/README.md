Fetch Dataminr Client Tailored Threat Intelligence (CTTI) alerts as issues, enrich them and create TIM indicators from their cyber entities. Each fetched alert becomes a Dataminr CTTI Alert issue, with no correlation rule to create. Keep the Enrich Issue - Dataminr CTTI playbook trigger enabled so each new issue is enriched.

This is the default integration for this content pack when configured by the Data Onboarder in Cortex XSIAM.

## Configure Dataminr CTTI in Cortex


| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The CTTI API URL for your tenant, ending in /api \(for example https://demo.ctti.us.dataminr.com/api\). | True |
| API Key | The CTTI API key, created in CTTI under Server Configuration -&amp;gt; API Keys. | True |
| Use system proxy settings | Indicates whether to use the system proxy settings to connect to the API. | False |
| Trust any certificate (not secure) | Indicates whether to allow connections without verifying SSL certificate's validity. | False |
| Saved Searches | The comma-separated saved search names or UUIDs to fetch alerts for \(up to 50\). Leave empty to stream all stream-enabled saved searches; the first-fetch backfill covers all of the key's saved searches. | False |
| Include Event Context | Fill the live brief, intel agents, predictive intelligence and mitigations from the fetched alert. Off: smaller alert records; these fields stay empty unless the playbook refreshes the live brief. | False |
| First Fetch Time | The time range to fetch alerts from on the first fetch, for example "1 day" or "12 hours". Keep this at 7 days or less: a saved-search change re-backfills this far, and alerts older than 7 days are not remembered, so they would be raised again. | False |
| Max Fetch | The maximum number of alerts to fetch per source \(backfill and stream\) in each fetch cycle. | False |
| Alert Severities | The CTTI severity levels to create issues for. Alerts at other levels are skipped, and are not fetched again if their level is added later. Leave empty for all levels. | False |
| Indicator Reputation | The reputation given to indicators created by the enrichment playbook and the enrich commands. CVEs with a CVSS score are scored from the CVSS score instead \(4.0 and above Bad, above 0 Suspicious\). | False |
| Source Reliability | The reliability of the source providing the intelligence data, for indicators created by the enrichment playbook and the enrich commands. | False |
| Traffic Light Protocol Color | The Traffic Light Protocol \(TLP\) designation to apply to indicators created by the enrichment playbook and the enrich commands. | False |
| Tags | The comma-separated tags to add to indicators created by the enrichment playbook and the enrich commands. | False |
| Alert type |  | False |
| Fetch alerts |  | False |
| Alerts Fetch Interval | The interval, in minutes, at which to poll CTTI for new alerts. | False |

## Setup: issues and enrichment

The integration fetches CTTI alerts and creates a **Dataminr CTTI Alert** issue for each one. You do not create or import a correlation rule: Cortex XSIAM creates the issues on fetch, and lists this as *Dataminr CTTI Alerts (automatically generated)* on **Threat Management > Detection Rules > Correlations**.

The **Enrich Issue - Dataminr CTTI** playbook enriches each new issue and creates its TIM indicators. The pack's trigger of the same name attaches the playbook to every new Dataminr CTTI Alert issue. Set it up as follows:

1. Configure an instance with **Fetch alerts** selected, **Alert type** set to `Dataminr CTTI Alert` and **Mapper (incoming)** set to `Dataminr CTTI - Incoming Mapper`. In **Alert Severities**, keep the CTTI levels that should become issues (High, Critical and Urgent by default). Click **Test**.
2. On **Automation Rules**, check that **Enrich Issue - Dataminr CTTI** is there and enabled, with the condition **Type = Dataminr CTTI Alert** OR **Dataminr CTTI Alert ID is not empty** (the second part catches the optional correlation-rule issues) and the playbook **Enrich Issue - Dataminr CTTI**. It is enabled when the pack installs. If it is missing, add it from **View Recommendations**.
3. Keep the instance enabled. The playbook runs the integration's commands, so it uses the instance's API key, and the indicators it creates get the instance's reputation, reliability, TLP and tags.
4. After the next fetch, open a new Dataminr CTTI Alert issue and check that **Enrich Issue - Dataminr CTTI** ran on its **Work Plan** tab.

Each enrichment is its own playbook task. To skip one, turn off its task in the playbook. Each task continues on error: one failure does not stop the others, and a War Room note says an enrichment failed.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### dataminrctti-saved-searches-get

***
List the CTTI saved searches visible to this API key, so real names/UUIDs can be copied into "Saved searches" instead of retyped.

#### Base Command

`dataminrctti-saved-searches-get`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.SavedSearches.id | String | The saved search UUID. | 
| DataminrCTTI.SavedSearches.name | String | The saved search display name. | 

#### Command example

```!dataminrctti-saved-searches-get```

#### Context Example

```json
{
    "DataminrCTTI": {
        "SavedSearches": [
            {
                "id": "c639bd82-b01c-4d6b-aaaf-07cb2aaae8a0",
                "userId": "1",
                "type": "saved",
                "name": "Attack Technique: Exploit Public-Facing Application",
                "description": "Cyberattacks from Threat actors through Exploit Public-Facing Application technique",
                "query": [
                    {
                        "id": "17823df5-fe78-43b1-87d1-914122e9473d",
                        "label": "Topic",
                        "values": [
                            "963155",
                            "963131"
                        ],
                        "operator": "equals"
                    },
                    {
                        "label": "Threat Actor",
                        "children": [
                            {
                                "id": "c5a7aa9a-266f-4876-b0b3-0699548a1e4d",
                                "label": "TTP: Technique ID",
                                "values": [
                                    "T1190"
                                ],
                                "operator": "equals"
                            }
                        ],
                        "groupKey": "Threat Actor"
                    }
                ],
                "tableConfig": null,
                "isStarred": false,
                "isShared": false,
                "createdAt": "2026-08-21T13:05:06.237Z",
                "updatedAt": "2026-08-21T13:05:06.237Z",
                "integrations": [
                    {
                        "integrationId": "61e139c7-7d5d-48d8-8e4b-bac91a696316"
                    },
                    {
                        "integrationId": "101a3cde-7d9a-46d7-9e06-8047dee5d7a5"
                    }
                ]
            }
        ]
    }
}
```

#### Human Readable Output

>### Saved Searches
>|Saved Search ID|Saved Search Name|
>|---|---|
>| c639bd82-b01c-4d6b-aaaf-07cb2aaae8a0 | Attack Technique: Exploit Public-Facing Application |
>| a2109498-effc-49c7-b367-e002a79503bd | Attack Technique: Exfiltration Over Web Service |
>| 7bc32711-4dfa-46da-afda-e939bb97a833 | Iran-Affiliated Threat Actors |
>| a3b38601-a743-4116-a288-f1fbb3b8399c | GCP Sidekick Stack Vulnerabilities |
>| 933dea22-27d0-4f19-adbd-163bd5353076 | Most Common Operational Technology Vendors |

### dataminrctti-alerts-get

***
Search CTTI alerts with one POST /alerts/search call. Does not ingest anything.

#### Base Command

`dataminrctti-alerts-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| since | The start of the window, for example "24 hours" or an ISO timestamp. Default is 24 hours. | Optional | 
| until | The optional end of the window. | Optional | 
| saved_search | The optional saved search name or UUID to restrict the search to. | Optional | 
| alert_id | The optional alert ID to look up. Finds the alert at any age; since and until are ignored, and it cannot be combined with saved_search. | Optional | 
| limit | The maximum number of alerts to return (1-1000). Default is 50. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Alerts.alertId | String | The alert ID. | 
| DataminrCTTI.Alerts.alertTimestamp | Date | The alert time \(e.g., 2020-01-01T00:11:22Z\). | 
| DataminrCTTI.Alerts.eventId | String | The event ID. | 
| DataminrCTTI.Alerts.coreAlert.headline | String | The alert headline. | 

#### Command example

```!dataminrctti-alerts-get since="7 days" limit=2```

#### Context Example

```json
{
    "DataminrCTTI": {
        "Alerts": [
            {
                "alertId": "08777186495904413429-1797608100000-1",
                "alertTimestamp": "2026-12-18T15:44:59.465Z",
                "eventId": "08777186495904413429-1797608100000-1",
                "schemaVersion": "1.0",
                "coreAlert": {
                    "headline": "U.S. Department of Justice hacked using CVE-2026-142748 NemesIIS vulnerability and ARTEX AI framework: Local Source via VK.",
                    "source": {
                        "name": "VK",
                        "href": "https://r.dataminr.com/AOABRyQyxQqBsLoMehOLQq",
                        "text": "Министерство юстиции США взломали с помощью ИИ и уязвимости NemesIIS \n \nВ Министерстве юстиции США сообщили о взломе системы экстренного оповещения сотрудников. Известно, что для атаки хакеры использовали критическую уязвимость NemesIIS (CVE-2026-142748) и агентный ИИ-фреймворк ARTEX. В итоге в руки...",
                        "channels": [
                            "chatter"
                        ],
                        "englishText": "The U.S. Department of Justice Was Hacked Using AI and a NemesIIS Vulnerability The U.S. Department of Justice reported that its emergency alert system for employees had been compromised. It is known that the hackers exploited a critical vulnerability in NemesIIS (CVE-2026-142748) and the ARTEX agen...",
                        "expandedHref": "https://vk.com/wall-10933209_260134"
                    },
                    "severity": {
                        "level": 3,
                        "label": "High"
                    },
                    "parentAlertId": "08777186495904413429-1797608100000-1",
                    "subHeadline": {
                        "title": null,
                        "content": []
                    }
                },
                "cyberEntities": {
                    "vulnerability": [
                        {
                            "id": "CVE-2026-142748",
                            "cvssScore": 9.8,
                            "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "exploitable": true,
                            "knownExploitedDate": "2026-12-08T00:00:00Z",
                            "epssScore": 99.8,
                            "publishedDate": "2026-12-08T18:23:30Z",
                            "description": "Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.",
                            "products": [
                                {
                                    "productName": "comos web",
                                    "productVendor": "siemens"
                                },
                                {
                                    "productName": "desigo cc",
                                    "productVendor": "siemens",
                                    "productVersion": "10.0"
                                }
                            ],
                            "updatedAt": "2026-12-18T15:45:09.669333+00:00"
                        }
                    ],
                    "malware": [],
                    "threatActor": [],
                    "url": [],
                    "ipAddress": [],
                    "hashValue": [],
                    "asOrg": []
                },
                "classification": {
                    "topics": [
                        {
                            "id": "963128",
                            "name": "Vendor Vulnerabilities"
                        },
                        {
                            "id": "853086",
                            "name": "Cybersecurity - Threats & Vulnerabilities"
                        }
                    ]
                },
                "realTimeIntelligence": {
                    "tacticalPredictiveIntelligence": {
                        "report": [
                            {
                                "type": "CYBER",
                                "title": "Active exploitation escalation",
                                "timeframe": "Immediate-ongoing",
                                "confidence": 88,
                                "probability": "High",
                                "likelyNextAction": "More opportunistic scanning and exploitation attempts against exposed Siemens/ASP.NET/IIS deployments are likely to increase over coming days."
                            },
                            {
                                "type": "CYBER",
                                "title": "Weaponization for credential theft",
                                "timeframe": "1-7 days",
                                "confidence": 72,
                                "probability": "Medium",
                                "likelyNextAction": "Attackers may shift from initial RCE to harvesting credentials/tokens from IIS/.NET environments and adjacent services."
                            }
                        ],
                        "summary": [
                            {
                                "type": "CYBER",
                                "content": "Prioritize patching/mitigation for affected IIS/.NET and Siemens components; verify exposure on internet-facing hosts first."
                            },
                            {
                                "type": "CYBER",
                                "content": "Hunt for NemesIIS-style code-injection/RCE indicators in IIS logs, .NET error traces, and unusual ASP.NET module activity."
                            }
                        ],
                        "version": "current",
                        "timestamp": "2026-12-18T15:44:56.074536733Z"
                    },
                    "agenticContext": [
                        {
                            "summary": [
                                {
                                    "type": "CYBER",
                                    "title": "CVE-2026-142748 severity and exploit landscape",
                                    "content": "CVE-2026-142748 affects .NET Framework and allows unauthenticated code execution over a network. It currently carries a CVSS score of 9.8, Critical, and an EPSS score of 99.8%, at the 99.9th percentile; public weaponized exploits exist. Earliest known exploitation of this vulnerability dates to Dece..."
                                },
                                {
                                    "type": "CYBER",
                                    "title": "Reported exposure",
                                    "content": "The affected system was used for employee emergency notifications. The intrusion may have exposed data belonging to employees of federal law enforcement agencies."
                                }
                            ],
                            "version": "current",
                            "timestamp": "2026-12-18T15:44:58.461148449Z"
                        }
                    ],
                    "entityIds": [
                        {
                            "id": "CVE-2026-142748",
                            "entityType": "ENTITY_VULNERABILITY"
                        }
                    ],
                    "updatedAt": "2026-12-18T15:45:09.661Z"
                },
                "matchedSavedSearches": [
                    {
                        "id": "16b77075-b3a7-4d54-8281-16084ff4129a",
                        "name": "Vulnerabilities in Common OT Products"
                    },
                    {
                        "id": "2288e063-d53c-41ea-af71-cd15aaf0e730",
                        "name": "Vulnerabilities in Common Products"
                    }
                ],
                "links": {
                    "realTimeIntelligence": "/public/v1/real-time-intelligence/08777186495904413429-1797608100000-1"
                },
                "exposureState": "unknown",
                "exposureStateUpdatedAt": "2026-12-18T15:45:09.803697Z",
                "appLinks": {
                    "detail": "https://demo.ctti.us.dataminr.com/alert/08777186495904413429-1797608100000-1"
                }
            },
            {
                "alertId": "310890348929593355352-1797607955000-1",
                "alertTimestamp": "2026-12-18T15:44:20.850Z",
                "eventId": "310890348929593355352-1797607955000-1",
                "schemaVersion": "1.0",
                "coreAlert": {
                    "headline": "Hitachi JP1/Integrated Management vulnerable to command injection, tracked as CVE-2026-107438: Local Source via VK.",
                    "source": {
                        "name": "VK",
                        "href": "https://r.dataminr.com/Gy1j0DbpqUuBkzlS7pSZAi",
                        "text": "CVE-2026-107438: инъекция команд в Hitachi JP1/Integrated Management\n\nhttps://kripta.biz/posts/459A7422-AAD0-4173-8D5D-90197385B3F5",
                        "channels": [
                            "chatter"
                        ],
                        "expandedHref": "https://vk.com/wall-240796709_9596"
                    },
                    "severity": {
                        "level": 1,
                        "label": "Low"
                    },
                    "parentAlertId": "310890348929593355352-1797607955000-1",
                    "subHeadline": {
                        "title": null,
                        "content": []
                    }
                },
                "cyberEntities": {
                    "vulnerability": [
                        {
                            "id": "CVE-2026-107438",
                            "cvssScore": 9.8,
                            "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "epssScore": 1.4,
                            "publishedDate": "2026-12-08T07:17:34Z",
                            "description": "OS Command Injection Vulnerability in JP1/Integrated Management 3 - Manager, JP1/Integrated Management 2 - Manager and JP1/Integrated Management - Manager.\nThis issue affects JP1/Integrated Management 3 - Manager: from 13-00 before 13-50-32; JP1/Integrated Management 2 - Manager: from 12-00 before 1...",
                            "products": [
                                {
                                    "productName": "integrated management 2 manager",
                                    "productVendor": "jp1"
                                },
                                {
                                    "productName": "integrated management 3 manager",
                                    "productVendor": "jp1"
                                }
                            ],
                            "updatedAt": "2026-12-18T15:44:29.564013+00:00"
                        }
                    ],
                    "malware": [],
                    "threatActor": [],
                    "url": [],
                    "ipAddress": [],
                    "hashValue": [],
                    "asOrg": []
                },
                "classification": {
                    "topics": [
                        {
                            "id": "963128",
                            "name": "Vendor Vulnerabilities"
                        },
                        {
                            "id": "853086",
                            "name": "Cybersecurity - Threats & Vulnerabilities"
                        }
                    ]
                },
                "realTimeIntelligence": {
                    "tacticalPredictiveIntelligence": {
                        "report": [
                            {
                                "type": "CYBER",
                                "title": "Patch availability",
                                "timeframe": "7-30 days",
                                "confidence": 70,
                                "probability": "Medium",
                                "likelyNextAction": "Vendors and integrators likely publish mitigations/updates and configuration guidance for JP1/Integrated Management command injection."
                            },
                            {
                                "type": "CYBER",
                                "title": "POC/weaponization discussion",
                                "timeframe": "1-7 days",
                                "confidence": 55,
                                "probability": "Medium",
                                "likelyNextAction": "Public or semi-public actors may share command-injection exploitation details or scripts targeting JP1/Integrated Management managers."
                            }
                        ],
                        "summary": [
                            {
                                "type": "CYBER",
                                "content": "Apply vendor patches/firmware updates for JP1/Integrated Management managers as soon as released; prioritize internet-exposed systems."
                            },
                            {
                                "type": "CYBER",
                                "content": "Hunt for exploitation indicators: anomalous network requests to manager endpoints with command-like parameters."
                            }
                        ],
                        "version": "current",
                        "timestamp": "2026-12-18T15:44:20.405295795Z"
                    },
                    "agenticContext": [
                        {
                            "summary": [
                                {
                                    "type": "CYBER",
                                    "title": "Affected JP1/Integrated Management versions",
                                    "content": "CVE-2026-107438 affects JP1/Integrated Management 3 - Manager versions 13-00 before 13-50-32, JP1/Integrated Management 2 - Manager versions 12-00 before 12-50-71, and JP1/Integrated Management - Manager versions 11-00 before 11-50-51."
                                },
                                {
                                    "type": "CYBER",
                                    "title": "Severity and exploitability",
                                    "content": "CVE-2026-107438 is currently rated CVSS 9.8, Critical; its network attack vector requires no privileges or user interaction. It currently carries an EPSS score of 1.4%, an estimated probability of exploitation in the next 30 days, at the 73rd percentile among CVEs."
                                }
                            ],
                            "version": "current",
                            "timestamp": "2026-12-18T15:44:20.243249770Z"
                        }
                    ],
                    "entityIds": [
                        {
                            "id": "CVE-2026-107438",
                            "entityType": "ENTITY_VULNERABILITY"
                        }
                    ],
                    "updatedAt": "2026-12-18T15:44:29.562Z"
                },
                "links": {
                    "realTimeIntelligence": "/public/v1/real-time-intelligence/310890348929593355352-1797607955000-1"
                },
                "exposureState": "unknown",
                "exposureStateUpdatedAt": "2026-12-18T15:44:29.688121Z",
                "appLinks": {
                    "detail": "https://demo.ctti.us.dataminr.com/alert/310890348929593355352-1797607955000-1"
                }
            }
        ]
    }
}
```

#### Human Readable Output

>### Alerts
>|Alert ID|Alert Name|Alert Time|Severity|
>|---|---|---|---|
>| [08777186495904413429-1797608100000-1](https://demo.ctti.us.dataminr.com/alert/08777186495904413429-1797608100000-1) | U.S. Department of Justice hacked using CVE-2026-142748 NemesIIS vulnerability and ARTEX AI framework: Local Source via VK. | 2026-12-18T15:44:59.465Z | High |
>| [310890348929593355352-1797607955000-1](https://demo.ctti.us.dataminr.com/alert/310890348929593355352-1797607955000-1) | Hitachi JP1/Integrated Management vulnerable to command injection, tracked as CVE-2026-107438: Local Source via VK. | 2026-12-18T15:44:20.850Z | Low |

### dataminrctti-match-reasons-get

***
Explain why an alert matches a saved search, with one POST /alerts/match-reasons call.

#### Base Command

`dataminrctti-match-reasons-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | The alert ID. In an issue's War Room it defaults to the issue's Dataminr CTTI Alert ID. | Optional | 
| saved_search | The comma-separated saved search names or UUIDs to explain the match for. In an issue's War Room it defaults to the issue's Matched Saved Searches. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.MatchReasons.alertId | String | The alert ID. | 
| DataminrCTTI.MatchReasons.savedSearchMatches | Unknown | The match reasons per saved search \(id, name, queryMatches, objectMatches\). | 
| DataminrCTTI.MatchReasons.queryMatches | Unknown | The query fields that matched. | 
| DataminrCTTI.MatchReasons.objectMatches | Unknown | The data objects that matched. | 

#### Command example

```!dataminrctti-match-reasons-get alert_id=5354666098432117837880-1792603883586-1 saved_search="Attack Technique: Exploit Public-Facing Application"```

#### Context Example

```json
{
    "DataminrCTTI": {
        "MatchReasons": {
            "alertId": "5354666098432117837880-1792603883586-1",
            "queryMatches": [],
            "objectMatches": [],
            "savedSearchMatches": [
                {
                    "id": "c639bd82-b01c-4d6b-aaaf-07cb2aaae8a0",
                    "name": "Attack Technique: Exploit Public-Facing Application",
                    "queryMatches": [
                        {
                            "fieldId": "17823df5-fe78-43b1-87d1-914122e9473d",
                            "fieldName": "Topic",
                            "operator": "equals",
                            "matches": [
                                {
                                    "value": "963156",
                                    "label": "Ransomware"
                                }
                            ]
                        },
                        {
                            "fieldId": "c5a7aa9a-266f-4876-b0b3-0699548a1e4d",
                            "fieldName": "TTP: Technique ID",
                            "operator": "equals",
                            "matches": [
                                {
                                    "name": {
                                        "value": "apt28",
                                        "label": "apt28"
                                    },
                                    "aliases": [
                                        "apt-c-20",
                                        "atk5"
                                    ],
                                    "countryOfOrigin": {
                                        "value": "ru",
                                        "label": "ru"
                                    },
                                    "ttps": [
                                        {
                                            "tacticName": "Persistence",
                                            "description": "Adversaries may grant additional permission levels to maintain persistent access to an adversary-controlled email account. \n\nFor example, the <code>Add-MailboxPermission</code> [PowerShell](https://attack.mitre.org/techniques/T1059/001) cmdlet, available in on-premises Exchange and in the cloud-base...",
                                            "techniqueId": "T1098.002",
                                            "techniqueName": "Additional Email Delegate Permissions",
                                            "topLevelTechniqueName": "Account Manipulation"
                                        },
                                        {
                                            "tacticName": "Privilege Escalation",
                                            "description": "Adversaries may grant additional permission levels to maintain persistent access to an adversary-controlled email account. \n\nFor example, the <code>Add-MailboxPermission</code> [PowerShell](https://attack.mitre.org/techniques/T1059/001) cmdlet, available in on-premises Exchange and in the cloud-base...",
                                            "techniqueId": "T1098.002",
                                            "techniqueName": "Additional Email Delegate Permissions",
                                            "topLevelTechniqueName": "Account Manipulation"
                                        }
                                    ],
                                    "dataSourceReferences": [
                                        {
                                            "reference": "https://aptnotes.malwareconfig.com/web/viewer.html?file=../APTnotes/2014/apt28.pdf"
                                        },
                                        {
                                            "reference": "https://attack.mitre.org/groups/G0007/"
                                        }
                                    ],
                                    "dataSources": [
                                        "malpedia",
                                        "alphahunt"
                                    ],
                                    "generatedAt": "2026-12-10T06:46:02.343Z",
                                    "tacticNames": [
                                        "persistence",
                                        "privilege escalation"
                                    ],
                                    "techniqueIds": [
                                        "t1098.002",
                                        "t1098.002"
                                    ],
                                    "techniqueNames": [
                                        "additional email delegate permissions",
                                        "additional email delegate permissions"
                                    ],
                                    "rawPayload": {
                                        "id": "apt28",
                                        "name": "APT28",
                                        "ttps": [
                                            {
                                                "tacticName": "Persistence",
                                                "description": "Adversaries may grant additional permission levels to maintain persistent access to an adversary-controlled email account. \n\nFor example, the <code>Add-MailboxPermission</code> [PowerShell](https://attack.mitre.org/techniques/T1059/001) cmdlet, available in on-premises Exchange and in the cloud-base...",
                                                "techniqueId": "T1098.002",
                                                "techniqueName": "Additional Email Delegate Permissions",
                                                "topLevelTechniqueName": "Account Manipulation"
                                            },
                                            {
                                                "tacticName": "Privilege Escalation",
                                                "description": "Adversaries may grant additional permission levels to maintain persistent access to an adversary-controlled email account. \n\nFor example, the <code>Add-MailboxPermission</code> [PowerShell](https://attack.mitre.org/techniques/T1059/001) cmdlet, available in on-premises Exchange and in the cloud-base...",
                                                "techniqueId": "T1098.002",
                                                "techniqueName": "Additional Email Delegate Permissions",
                                                "topLevelTechniqueName": "Account Manipulation"
                                            }
                                        ],
                                        "aliases": [
                                            "APT-C-20",
                                            "ATK5"
                                        ],
                                        "dataSources": [
                                            "Malpedia",
                                            "alphahunt"
                                        ],
                                        "description": "APT28, also known as Fancy Bear, Sofacy, Sednit, or Pawn Storm, is a cyber threat actor group with strong links to Russia’s military intelligence service (GRU), notably Units 26165 and 20728. Identified over a decade ago, APT28 has conducted extensive cyber-espionage operations targeting governments...",
                                        "countryOfOrigin": "RU",
                                        "dataminrEntityId": "36rpo7tlsjkyaevh2lcpochwsa",
                                        "dataSourceReferences": [
                                            {
                                                "reference": "https://aptnotes.malwareconfig.com/web/viewer.html?file=../APTnotes/2014/apt28.pdf"
                                            },
                                            {
                                                "reference": "https://attack.mitre.org/groups/G0007/"
                                            }
                                        ]
                                    },
                                    "updatedAt": "2026-12-10T06:46:11.086Z",
                                    "dataminrEntityId": "36rpo7tlsjkyaevh2lcpochwsa"
                                }
                            ]
                        }
                    ],
                    "objectMatches": []
                }
            ]
        }
    }
}
```

#### Human Readable Output

>### Match Reasons for 5354666098432117837880-1792603883586-1
>|Saved Search|Field|Operator|Matches|
>|---|---|---|---|
>| Attack Technique: Exploit Public-Facing Application | Topic | equals | Ransomware |
>| Attack Technique: Exploit Public-Facing Application | TTP: Technique ID | equals | apt28 |

### dataminrctti-real-time-intelligence-get

***
Get real-time intelligence (live brief, agentic context, predictive intelligence) for one or more event IDs.

#### Base Command

`dataminrctti-real-time-intelligence-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| event_id | The comma-separated event IDs (up to 100). Use eventId, not alertId. In an issue's War Room it defaults to the issue's event ID. | Optional | 
| alert_url | The CTTI alert link to put under the rendered live brief and intel agents. In an issue's War Room it defaults to the issue's External Link. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.RealTimeIntelligence.eventId | String | The event ID. | 
| DataminrCTTI.RealTimeIntelligence.updatedAt | Date | The time the intelligence was last updated \(e.g., 2020-01-01T00:11:22Z\). | 
| DataminrCTTI.RealTimeIntelligence.tailoredLiveBrief | Unknown | The tailored live brief. | 
| DataminrCTTI.RealTimeIntelligence.agenticContext | Unknown | The agentic context. | 
| DataminrCTTI.RealTimeIntelligence.tacticalPredictiveIntelligence | Unknown | The tactical predictive intelligence. | 
| DataminrCTTI.RealTimeIntelligence.live_brief_md | String | The live brief as Markdown, or N/A. | 
| DataminrCTTI.RealTimeIntelligence.intel_agents_md | String | The intel agents summary as Markdown, or N/A. | 
| DataminrCTTI.RealTimeIntelligence.predictive_md | String | The predictive intelligence table as Markdown, or N/A. | 
| DataminrCTTI.RealTimeIntelligence.mitigations_md | String | The recommended mitigations as Markdown, or N/A. | 

#### Command example

```!dataminrctti-real-time-intelligence-get event_id=2151993965915760714783-1792496333000-1```

#### Context Example

```json
{
    "DataminrCTTI": {
        "RealTimeIntelligence": [
            {
                "eventId": "2151993965915760714783-1792496333000-1",
                "updatedAt": "2026-10-21T19:50:44.333Z",
                "tacticalPredictiveIntelligence": {
                    "report": [
                        {
                            "type": "CYBER",
                            "title": "Campaign Targeting Vulnerable Routers",
                            "timeframe": "Immediate-ongoing",
                            "confidence": 78,
                            "probability": "Medium",
                            "likelyNextAction": "Actors behind the IPs likely broaden scans for NETGEAR DGN1000 and D-Link DIR-645 exposed management interfaces."
                        },
                        {
                            "type": "CYBER",
                            "title": "Infrastructure Reuse / Rotation",
                            "timeframe": "7-30 days",
                            "confidence": 70,
                            "probability": "Medium",
                            "likelyNextAction": "The same ASN-hosted infrastructure may rotate IPs to evade reputation blocks while continuing automated exploit attempts."
                        }
                    ],
                    "summary": [
                        {
                            "type": "CYBER",
                            "content": "Block or restrict inbound access to router management endpoints (e.g., setup.cgi/HNAP) from the internet; enforce allowlists."
                        },
                        {
                            "type": "CYBER",
                            "content": "Prioritize firmware upgrades for NETGEAR DGN1000 (<1.1.00.48) and D-Link DIR-645 (a1) and retire end-of-life devices."
                        }
                    ],
                    "version": "current",
                    "timestamp": "2026-10-21T19:50:37.101Z"
                },
                "agenticContext": [
                    {
                        "summary": [
                            {
                                "type": "CYBER",
                                "title": "Vulnerability landscape CVE-2024-12847 and CVE-2015-2051",
                                "content": "CVE-2024-12847 is a NETGEAR DGN1000 authentication-bypass flaw that allows unauthenticated remote attackers to execute operating system commands as root via crafted HTTP requests to setup.cgi. CVE-2015-2051 is a D-Link DIR-645 HNAP interface command-injection vulnerability that enables remote comman..."
                            },
                            {
                                "type": "CYBER",
                                "title": "Severity and exploitability profile",
                                "content": "CVE-2024-12847 carries a CVSS 9.8 network attack vector with pre-auth command execution, making it automation-friendly and high-impact on edge devices. CVE-2015-2051 carries CVSS 8.8 network exploitability and has a longstanding exploitation history dating back to at least 2019 for known exploited s..."
                            }
                        ],
                        "version": "current",
                        "timestamp": "2026-10-21T19:50:37.165Z"
                    }
                ],
                "entityIds": [
                    {
                        "id": "101.53.225.128",
                        "entityType": "ENTITY_IP_ADDRESS"
                    },
                    {
                        "id": "CVE-2024-12847",
                        "entityType": "ENTITY_VULNERABILITY"
                    }
                ],
                "live_brief_md": "N/A",
                "intel_agents_md": "#### Cyber Context\n- **Vulnerability landscape CVE-2024-12847 and CVE-2015-2051**: CVE-2024-12847 is a NETGEAR DGN1000 authentication-bypass flaw that allows unauthenticated remote attackers to execute operating system commands as root via crafted HTTP requests to setup.cgi. CVE-2015-2051 is a D-Lin...",
                "predictive_md": "| Title | Timeframe | Probability | Likely next action |\n| --- | --- | --- | --- |\n| Campaign Targeting Vulnerable Routers | Immediate-ongoing | Medium | Actors behind the IPs likely broaden scans for NETGEAR DGN1000 and D-Link DIR-645 exposed management interfaces. |\n| Infrastructure Reuse / Rotati...",
                "mitigations_md": "- Block or restrict inbound access to router management endpoints (e.g., setup.cgi/HNAP) from the internet; enforce allowlists.\n- Prioritize firmware upgrades for NETGEAR DGN1000 (<1.1.00.48) and D-Link DIR-645 (a1) and retire end-of-life devices.\n- Hunt for exploit indicators targeting setup.cgi an..."
            }
        ]
    }
}
```

#### Human Readable Output

>### Real-Time Intelligence
>|Event ID|Updated At|Intel Agents|Predictive Intelligence|
>|---|---|---|---|
>| 2151993965915760714783-1792496333000-1 | 2026-10-21T19:50:44.333Z | true | true |

### dataminrctti-entity-get

***
Get one CTTI entity with one POST /entity/bulk call.

#### Base Command

`dataminrctti-entity-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_type | The CTTI entity type. Possible values are: ipAddress, url, vulnerability, malware, threatActor, asOrg, hashValue. | Required | 
| entity_id | The entity ID or value, for example an IP or a CVE ID. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Entity.type | String | The CTTI entity type. | 
| DataminrCTTI.Entity.entity | String | The entity value as returned by CTTI \(lowercased\). | 
| DataminrCTTI.Entity.payload | Unknown | The entity detail from CTTI. | 

#### Command example

```!dataminrctti-entity-get entity_type=asOrg entity_id=4f0d4fabd16f0f924b62e931809946769de31e19```

#### Context Example

```json
{
    "DataminrCTTI": {
        "Entity": [
            {
                "type": "asOrg",
                "entity": "4f0d4fabd16f0f924b62e931809946769de31e19",
                "payload": {
                    "id": "4f0d4fabd16f0f924b62e931809946769de31e19",
                    "asn": "AS9541",
                    "asOrg": "Cyber Internet Services (Pvt) Ltd."
                }
            }
        ]
    }
}
```

#### Human Readable Output

>### Entity: 4f0d4fabd16f0f924b62e931809946769de31e19
>|asOrg|asn|id|
>|---|---|---|
>| Cyber Internet Services (Pvt) Ltd. | AS9541 | 4f0d4fabd16f0f924b62e931809946769de31e19 |

### dataminrctti-entity-bulk-get

***
Get up to 100 CTTI entities of one type with one POST /entity/bulk call. Unknown IDs are left out.

#### Base Command

`dataminrctti-entity-bulk-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_type | The CTTI entity type. One type per call. Possible values are: ipAddress, url, vulnerability, malware, threatActor, asOrg, hashValue. | Required | 
| entity_ids | The comma-separated entity IDs, up to 100. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Entity.type | String | The CTTI entity type. | 
| DataminrCTTI.Entity.entity | String | The entity value as returned by CTTI \(lowercased\). | 
| DataminrCTTI.Entity.payload | Unknown | The entity detail from CTTI. | 

#### Command example

```!dataminrctti-entity-bulk-get entity_type=ipAddress entity_ids=101.53.225.128```

#### Context Example

```json
{
    "DataminrCTTI": {
        "Entity": [
            {
                "type": "ipAddress",
                "entity": "101.53.225.128",
                "payload": {
                    "id": "101.53.225.128",
                    "ip": "101.53.225.128",
                    "CAL": [
                        {
                            "status": "Unassigned"
                        }
                    ],
                    "rawIp": "101.53.225[.]128",
                    "ipType": "IPv4",
                    "version": "2"
                }
            }
        ]
    }
}
```

#### Human Readable Output

>### Entities (1 of 1 found)
>|Entity|Type|
>|---|---|
>| 101.53.225.128 | ipAddress |

### dataminrctti-ioc-enrich

***
Looks up Dataminr CTTI entities of one type and creates TIM indicators for them.

#### Base Command

`dataminrctti-ioc-enrich`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_type | The CTTI entity type. One type per call. Possible values are: ipAddress, url, vulnerability, malware, threatActor, asOrg, hashValue. | Required | 
| entity_ids | The comma-separated entity IDs, up to 100. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Entity.type | String | The CTTI entity type. | 
| DataminrCTTI.Entity.entity | String | The entity value as returned by CTTI \(lowercased\). | 
| DataminrCTTI.Entity.payload | Unknown | The entity detail from CTTI. | 
| DataminrCTTI.IOC.value | String | The indicator value. | 
| DataminrCTTI.IOC.type | String | The indicator type. | 
| DataminrCTTI.IOC.score | Number | The indicator score. | 
| DataminrCTTI.IOC.entity_type | String | The CTTI entity type the indicator came from. | 
| DataminrCTTI.IOC.entity_id | String | The CTTI entity ID the indicator came from. | 

#### Command example

```!dataminrctti-ioc-enrich entity_type=vulnerability entity_ids=CVE-2021-23263```

#### Context Example

```json
{
    "DataminrCTTI": {
        "Entity": [
            {
                "type": "vulnerability",
                "entity": "CVE-2021-23263",
                "payload": {
                    "id": "CVE-2021-23263",
                    "cpes": [
                        "cpe:2.3:a:craftercms:crafter_cms:*:*:*:*:*:*:*:*",
                        "cpe:2.3:a:craftercms:crafter_cms:*:*:*:*:*:*:*:*"
                    ],
                    "cvss": 5.9,
                    "cwes": [
                        {
                            "id": "CWE-402",
                            "description": "Transmission of Private Resources into a New Sphere"
                        },
                        {
                            "id": "CWE-668",
                            "description": "Exposure of Resource to Wrong Sphere"
                        }
                    ],
                    "products": [
                        {
                            "productName": "crafter cms",
                            "productVendor": "craftercms"
                        }
                    ],
                    "epssScore": 4.4,
                    "cvssVector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "dataSources": [
                        "VulnCheck"
                    ],
                    "description": "Unauthenticated remote attackers can read textual content via FreeMarker including files /scripts/, /templates/ and some of the files in /.git/* (non-binary).",
                    "exploitable": true,
                    "publishedDate": "2021-12-02T16:15:07Z",
                    "epssPercentile": 0.9175,
                    "exploitPocLinks": [
                        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2021/CVE-2021-23263.yaml"
                    ],
                    "knownExploitedDate": "2025-02-27T00:00:00Z",
                    "dataSourceReferences": [
                        {
                            "reference": "http://www.cnnvd.org.cn/web/xxk/ldxqById.tag?CNNVD=CNNVD-202112-079"
                        },
                        {
                            "reference": "https://bdu.fstec.ru/vul/2022-00037"
                        }
                    ],
                    "exploitAvailablePublic": true,
                    "exploitFirstPublishedDate": "2026-11-30T00:00:00Z",
                    "exploitAvailableCommercial": false,
                    "exploitAvailableWeaponized": true,
                    "exploitMostRecentPublishedDate": "2026-11-30T00:00:00Z"
                }
            }
        ],
        "IOC": [
            {
                "value": "CVE-2021-23263",
                "type": "CVE",
                "score": 3,
                "entity_type": "vulnerability",
                "entity_id": "CVE-2021-23263"
            }
        ]
    }
}
```

#### Human Readable Output

>### Entities (1 of 1 found)
>|Entity|Type|
>|---|---|
>| CVE-2021-23263 | vulnerability |
>
>
>### IOCs
>|value|type|score|
>|---|---|---|
>| CVE-2021-23263 | CVE | 3 |

### ip

***
Check whether one or more IPs are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`ip`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ip | The IPs to check, comma-separated. Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.IP.value | String | The IP address. | 
| DataminrCTTI.IP.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.IP.asn | String | The ASN. | 
| DataminrCTTI.IP.asowner | String | The ASN organization. | 
| DataminrCTTI.IP.geocountry | String | The country. | 
| DataminrCTTI.IP.region | String | The region. | 
| DataminrCTTI.IP.port | Unknown | The open ports. | 
| IP.Address | String | The IP address. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. | 

#### Command example

```!ip ip=101.53.225.128```

#### Context Example

```json
{
    "IP": [
        {
            "Address": "101.53.225.128"
        }
    ],
    "DBotScore": [
        {
            "Indicator": "101.53.225.128",
            "Type": "ip",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI": {
        "IP": {
            "value": "101.53.225.128",
            "found": true
        }
    }
}
```

#### Human Readable Output

>### IP Address
>|Value|Found|
>|---|---|
>| 101.53.225.128 | true |

### url

***
Check whether one or more URLs/domains are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`url`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| url | The URLs or domains to check, comma-separated. Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.URL.value | String | The URL or domain. | 
| DataminrCTTI.URL.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.URL.creationdate | Date | The domain creation date \(e.g., 2020-01-01T00:11:22Z\). | 
| DataminrCTTI.URL.expirationdate | Date | The domain expiration date \(e.g., 2020-01-01T00:11:22Z\). | 
| DataminrCTTI.URL.registrarname | String | The domain registrar. | 
| DataminrCTTI.URL.nameservers | Unknown | The name servers. | 
| DataminrCTTI.URL.sslcertificateissuedto | String | The TLS certificate common name. | 
| URL.Data | String | The URL or domain. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. | 

#### Command example

```!url url=support.sieens.de```

#### Context Example

```json
{
    "URL": [
        {
            "Data": "support.sieens.de"
        }
    ],
    "DBotScore": [
        {
            "Indicator": "support.sieens.de",
            "Type": "url",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI": {
        "URL": {
            "value": "support.sieens.de",
            "found": true,
            "nameservers": [
                "ns1.dovendi.nl",
                "ns2.dovendi.eu"
            ],
            "sslcertificateissuedto": "sieens.de"
        }
    }
}
```

#### Human Readable Output

>### URL
>|Value|Found|nameservers|sslcertificateissuedto|
>|---|---|---|---|
>| support.sieens.de | true | ns1.dovendi.nl,<br>ns2.dovendi.eu,<br>ns3.dovendi.eu | sieens.de |

### file

***
Check whether one or more file hashes are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`file`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| file | The file hashes to check, comma-separated (MD5/SHA1/SHA256). Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.File.value | String | The file hash. | 
| DataminrCTTI.File.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| File.MD5 | String | The MD5 hash, if the value is one. | 
| File.SHA1 | String | The SHA1 hash, if the value is one. | 
| File.SHA256 | String | The SHA256 hash, if the value is one. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. | 

#### Command example

```!file file=a8f92ff90a5b21165b0a1c8d574600aed1c97284```

#### Context Example

```json
{
    "File": [
        {
            "Hashes": [
                {
                    "type": "SHA1",
                    "value": "a8f92ff90a5b21165b0a1c8d574600aed1c97284"
                }
            ],
            "SHA1": "a8f92ff90a5b21165b0a1c8d574600aed1c97284"
        }
    ],
    "DBotScore": [
        {
            "Indicator": "a8f92ff90a5b21165b0a1c8d574600aed1c97284",
            "Type": "file",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI": {
        "File": {
            "value": "a8f92ff90a5b21165b0a1c8d574600aed1c97284",
            "found": true
        }
    }
}
```

#### Human Readable Output

>### File
>|Value|Found|
>|---|---|
>| a8f92ff90a5b21165b0a1c8d574600aed1c97284 | true |

### cve

***
Check whether one or more CVEs are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`cve`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| cve | The CVE IDs to check, comma-separated. Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.CVE.value | String | The CVE ID. | 
| DataminrCTTI.CVE.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.CVE.cvss | Number | The CVSS score. | 
| DataminrCTTI.CVE.cvssvector | String | The CVSS vector. | 
| DataminrCTTI.CVE.cvssversion | Number | The CVSS version. | 
| DataminrCTTI.CVE.description | String | The CVE description. | 
| DataminrCTTI.CVE.published | Date | The publish date \(e.g., 2020-01-01T00:11:22Z\). | 
| DataminrCTTI.CVE.vulnerableproducts | Unknown | The vulnerable products \(CPEs\). | 
| DataminrCTTI.CVE.publications | Unknown | The reference links. | 
| CVE.ID | String | The CVE ID. | 
| CVE.CVSS.Score | Number | The CVSS score, when known. | 
| CVE.CVSS.Version | Number | The CVSS version, when known. | 
| CVE.CVSS.Vector | String | The CVSS vector, when known. | 
| CVE.CVSS.Table | Unknown | The CVSS base score and vector metrics, when known. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. | 

#### Command example

```!cve cve=CVE-2015-2051```

#### Context Example

```json
{
    "CVE": [
        {
            "ID": "CVE-2015-2051",
            "CVSS": {
                "Score": 8.8,
                "Version": 3.1,
                "Vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "Table": [
                    {
                        "metrics": "Base Score",
                        "value": "8.8"
                    },
                    {
                        "metrics": "AV",
                        "value": "A"
                    }
                ]
            },
            "Published": "2015-02-23T17:59:08Z",
            "Description": "The D-Link DIR-645 Wired/Wireless Router Rev. Ax with firmware 1.04b12 and earlier allows remote attackers to execute arbitrary commands via a GetDeviceSettings action to the HNAP interface.\nPublished: 2015-02-23\nCWE-77: Improper Neutralization of Special Elements used in a Command\nEPSS: 97.1% chanc...",
            "Publications": [
                {
                    "source": "DataminrCTTI",
                    "title": "Exploit PoC",
                    "link": "http://securityadvisories.dlink.com/security/publication.aspx?name=SAP10051",
                    "timestamp": null
                },
                {
                    "source": "DataminrCTTI",
                    "title": "Exploit PoC",
                    "link": "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/linux/http/dlink_hnap_header_exec_noauth.rb",
                    "timestamp": null
                }
            ],
            "VulnerableProducts": [
                {
                    "CPE": "cpe:2.3:h:dlink:dir-645:a1:*:*:*:*:*:*:*"
                },
                {
                    "CPE": "cpe:2.3:h:d-link:dir-645:a1:*:*:*:*:*:*:*"
                }
            ]
        }
    ],
    "DBotScore": [
        {
            "Indicator": "CVE-2015-2051",
            "Type": "cve",
            "Vendor": "DataminrCTTI",
            "Score": 3,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI": {
        "CVE": {
            "value": "CVE-2015-2051",
            "found": true,
            "cvss": 8.8,
            "cvssvector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvssversion": 3.1,
            "description": "The D-Link DIR-645 Wired/Wireless Router Rev. Ax with firmware 1.04b12 and earlier allows remote attackers to execute arbitrary commands via a GetDeviceSettings action to the HNAP interface.\nPublished: 2015-02-23\nCWE-77: Improper Neutralization of Special Elements used in a Command\nEPSS: 97.1% chanc...",
            "published": "2015-02-23T17:59:08Z",
            "vulnerableproducts": [
                {
                    "CPE": "cpe:2.3:h:dlink:dir-645:a1:*:*:*:*:*:*:*"
                },
                {
                    "CPE": "cpe:2.3:h:d-link:dir-645:a1:*:*:*:*:*:*:*"
                }
            ],
            "publications": [
                {
                    "title": "Exploit PoC",
                    "source": "DataminrCTTI",
                    "link": "http://securityadvisories.dlink.com/security/publication.aspx?name=SAP10051"
                },
                {
                    "title": "Exploit PoC",
                    "source": "DataminrCTTI",
                    "link": "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/linux/http/dlink_hnap_header_exec_noauth.rb"
                }
            ]
        }
    }
}
```

#### Human Readable Output

>### Vulnerability
>|Value|Found|cvss|cvssscore|cvssvector|cvssversion|description|published|
>|---|---|---|---|---|---|---|---|
>| CVE-2015-2051 | true | 8.8 | 8.8 | CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | 3.1 | The D-Link DIR-645 Wired/Wireless Router Rev. Ax with firmware 1.04b12 and earlier allows remote attackers to execute arbitrary commands via a GetDeviceSettings action to the HNAP interface.<br>Published: 2015-02-23<br>CWE-77: Improper Neutralization of Special Elements used in a Command<br>EPSS: 97.1% chance of exploitation in the next 30 days (higher than 99.89% of all CVEs) | 2015-02-23T17:59:08Z |

### dataminrctti-malware-enrich

***
Enrich one or more malware families from Dataminr CTTI. The DBot score only applies to a Malware indicator that already exists in TIM, so the indicators are created only when Create TIM Indicators is on.

#### Base Command

`dataminrctti-malware-enrich`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| malware | The comma-separated CTTI malware ids, a lowercase slug of the name (for example "blackcat" for BlackCat). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Malware.value | String | The malware name. | 
| DataminrCTTI.Malware.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.Malware.description | String | The CTTI description of the malware family, when known. | 
| DataminrCTTI.Malware.aliases | Unknown | The known aliases for the malware family, when known. | 
| DBotScore.Indicator | String | The indicator that was checked. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. | 

#### Command example

```!dataminrctti-malware-enrich malware=blackcat```

#### Context Example

```json
{
    "DataminrCTTIMalwareIndicator": [
        {
            "value": "BlackCat",
            "trafficlightprotocol": "AMBER",
            "description": "ALPHV, also known as BlackCat or Noberus, is a ransomware family that is deployed as part of Ransomware as a Service (RaaS) operations. ALPHV is written in the Rust programming language and supports execution on Windows, Linux-based operating systems (Debian, Ubuntu, ReadyNAS, Synology), and VMWare ...",
            "operatingsystemrefs": [
                "Linux"
            ]
        }
    ],
    "DBotScore": [
        {
            "Indicator": "BlackCat",
            "Type": "Malware",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI": {
        "Malware": {
            "value": "BlackCat",
            "found": true,
            "description": "ALPHV, also known as BlackCat or Noberus, is a ransomware family that is deployed as part of Ransomware as a Service (RaaS) operations. ALPHV is written in the Rust programming language and supports execution on Windows, Linux-based operating systems (Debian, Ubuntu, ReadyNAS, Synology), and VMWare ..."
        }
    }
}
```

#### Human Readable Output

>### Malware
>|Value|Found|description|operatingsystemrefs|
>|---|---|---|---|
>| BlackCat | true | ALPHV, also known as BlackCat or Noberus, is a ransomware family that is deployed as part of Ransomware as a Service (RaaS) operations. ALPHV is written in the Rust programming language and supports execution on Windows, Linux-based operating systems (Debian, Ubuntu, ReadyNAS, Synology), and VMWare ESXi. ALPHV is marketed as ALPHV on cybercrime forums, but is commonly called BlackCat by security researchers due to an icon of a black cat appearing on its leak site. ALPHV has been observed being deployed in ransomware attacks since November 18, 2021.<br>ALPHV can be configured to encrypt files using either the AES or ChaCha20 algorithms. In order to maximize the amount of ransomed data, ALPHV can delete volume shadow copies, stop processes and services, and stop virtual machines on ESXi servers. ALPHV can self-propagate by using PsExec to remote execute itself on other hosts on the local network. | Linux |

### dataminrctti-threat-actor-enrich

***
Enrich one or more threat actors from Dataminr CTTI. The DBot score only applies to a Threat Actor indicator that already exists in TIM, so the indicators are created only when Create TIM Indicators is on.

#### Base Command

`dataminrctti-threat-actor-enrich`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_actor | The comma-separated CTTI threat actor ids, a lowercase slug of the name (for example "apt28" for APT28). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.ThreatActor.value | String | The threat actor name. | 
| DataminrCTTI.ThreatActor.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.ThreatActor.description | String | The CTTI description of the threat actor, when known. | 
| DataminrCTTI.ThreatActor.aliases | Unknown | The known aliases for the threat actor, when known. | 
| DBotScore.Indicator | String | The indicator that was checked. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. | 

#### Command example

```!dataminrctti-threat-actor-enrich threat_actor=apt28```

#### Context Example

```json
{
    "DataminrCTTIThreatActorIndicator": [
        {
            "value": "APT28",
            "trafficlightprotocol": "AMBER",
            "description": "APT28, also known as Fancy Bear, Sofacy, Sednit, or Pawn Storm, is a cyber threat actor group with strong links to Russia’s military intelligence service (GRU), notably Units 26165 and 20728. Identified over a decade ago, APT28 has conducted extensive cyber-espionage operations targeting governments...",
            "aliases": [
                "APT-C-20",
                "ATK5"
            ],
            "publications": [
                {
                    "title": "Reference",
                    "source": "DataminrCTTI",
                    "link": "https://aptnotes.malwareconfig.com/web/viewer.html?file=../APTnotes/2014/apt28.pdf"
                },
                {
                    "title": "Reference",
                    "source": "DataminrCTTI",
                    "link": "https://attack.mitre.org/groups/G0007/"
                }
            ],
            "geocountry": "RU"
        }
    ],
    "DBotScore": [
        {
            "Indicator": "APT28",
            "Type": "Threat Actor",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI": {
        "ThreatActor": {
            "value": "APT28",
            "found": true,
            "description": "APT28, also known as Fancy Bear, Sofacy, Sednit, or Pawn Storm, is a cyber threat actor group with strong links to Russia’s military intelligence service (GRU), notably Units 26165 and 20728. Identified over a decade ago, APT28 has conducted extensive cyber-espionage operations targeting governments...",
            "aliases": [
                "APT-C-20",
                "ATK5"
            ]
        }
    }
}
```

#### Human Readable Output

>### Threat Actor
>|Value|Found|description|aliases|geocountry|
>|---|---|---|---|---|
>| APT28 | true | APT28, also known as Fancy Bear, Sofacy, Sednit, or Pawn Storm, is a cyber threat actor group with strong links to Russia’s military intelligence service (GRU), notably Units 26165 and 20728. Identified over a decade ago, APT28 has conducted extensive cyber-espionage operations targeting governments, military entities, corporations, and critical infrastructure worldwide.<br>The group is recognized for its use of sophisticated phishing campaigns, zero-day exploits, and custom malware such as Hatvibe, CherrySpy, Graphite Implant, and CredoMap. APT28 also utilizes open-source tools like Empire and legitimate system utilities in living-off-the-land (LOTL) techniques to maintain persistence and evade detection.<br>In recent years, APT28 has exploited vulnerabilities like CVE-2023-23397 in Microsoft Outlook to harvest credentials, while also using cloud services such as Google Drive and OneDrive for command and control. The group has been linked to operations targeting French entities, including organizations involved in the 2024 Olympic and Paralympic Games, and continues cyber operations against Ukrainian infrastructure amid the ongoing conflict. | APT-C-20,<br>ATK5,<br>Blue Athena,<br>BlueDelta,<br>FANCY BEAR,<br>FROZENLAKE,<br>Fighting Ursa,<br>Forest Blizzard,<br>G0007,<br>Grey-Cloud,<br>Grizzly Steppe,<br>Group 74,<br>Group-4127,<br>GruesomeLarch,<br>IRON TWILIGHT,<br>ITG05,<br>Pawn Storm,<br>SIG40,<br>SNAKEMACKEREL,<br>STRONTIUM,<br>Sednit,<br>Sofacy,<br>Swallowtail,<br>T-APT-12,<br>TA422,<br>TG-4127,<br>Threat Group-4127,<br>Tsar Team,<br>TsarTeam,<br>UAC-0001,<br>UAC-0028 | RU |
