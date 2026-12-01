# Intel471 Credentials

Fetches leaked credentials from the Intel471 Credentials API (`/credentials/stream`) and creates an incident per credential. The **Intel 471 Leaked Credential** playbook then extracts the indicators carried by each credential from the incident and links them to it.

Some changes have been made that might affect your existing content.
If you are upgrading from a previous version of this integration, see [Breaking Changes](#breaking-changes-from-the-previous-version-of-this-integration---intel471-credentials).

## How it works

The primary command is `fetch-incidents`:

1. Leaked credentials are pulled from `/credentials/stream`.
2. Each credential becomes one incident of type **Intel 471 Leaked Credential** (configurable), named `Intel 471 Leaked Credential: <login> @ <domain>`, with the info stealer attributes attached as incident labels and the raw API record kept in `rawJSON`.
3. The incidents are returned to the server, which creates them. The fetch itself does not create any indicators.
4. The **Intel 471 Leaked Credential** playbook runs on each new incident and extracts its indicators with `extractIndicators`, which links them to the incident. The incident details carry the observables the credential holds:

   | Source field | Observable |
   | --- | --- |
   | `data.credential_login` | Login (email address or account name) |
   | `data.detection_domain`, `data.credential_domain` | Domain |
   | `data.info_stealer.ip` | IP address of the infected host |
   | `data.info_stealer.pc_name` | PC name of the infected host |

Use `intel471-credentials-get-indicators` to preview the typed indicators a credential carries, with the configured reputation, TLP color and tags applied. The command creates nothing.

## Notes

* On the first run, the integration fetches credentials with `last_updated_ts` newer than the configured "First fetch timestamp" (default: 7 days).
* Subsequent runs continue from the stream cursor returned by the API.

## Prerequisites

The integration authenticates to the Intel471 Credentials API with HTTP Basic auth (**Username** = API username, **Password** = API key). To obtain these credentials:

1. Sign in to the [Intel471 Developer Portal](https://developer.intel471.com/) using your organization SSO account (or sign up if this is your first visit).
2. Confirm that your organization has an active subscription that grants access to the Credentials Intelligence product. If it does not, contact your Intel471 account manager to enable it.
3. In the portal, open **API Keys** (under your account menu) and click **Create new API key**.
4. Copy the generated **username** and **API key** — the API key is shown only once.
5. Use these values in the **Username** and **Password** fields of the configuration below.

## Configure Intel471 Credentials in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Username | HTTP Basic auth credentials for the Intel471 Credentials API — enter your API username and API key. | True |
| Password | The API key used as the HTTP Basic auth password. | True |
| Use system proxy settings | When enabled, requests are routed through the system proxy configured on the Cortex engine. | False |
| Trust any certificate (not secure) | When enabled, SSL certificate verification is skipped. Not recommended for production use. | False |
| Fetch incidents |  | False |
| Incident type | The incident type to create for each fetched credential. Defaults to Intel 471 Leaked Credential, which runs the Intel 471 Leaked Credential playbook. | False |
| First fetch timestamp (&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days) | The time to go back when performing the first fetch. | False |
| Maximum number of incidents per fetch | The maximum number of credentials to pull per fetch. Each credential becomes one incident. | False |
| Incidents Fetch Interval | How often \(in minutes\) the integration polls the Intel471 API for new credentials. | False |
| Indicator Reputation | The reputation applied to the indicators returned by the intel471-credentials-get-indicators command. Indicators created from fetched incidents are extracted by the playbook and are not affected. | False |
| Traffic Light Protocol Color | The Traffic Light Protocol \(TLP\) designation applied to the indicators returned by the intel471-credentials-get-indicators command. | False |
| Tags | Tags applied to the indicators returned by the intel471-credentials-get-indicators command. Supports CSV values. | False |
| Credential set name | The credential set name to filter results by. | False |
| Credential set id | The credential set ID to filter results by. | False |
| Credential login | Search results by credential login. | False |
| Domain | The credential detection domain to filter results by. | False |
| Affiliation group | The affiliation group to filter results by. Possible values: my_employees, my_customers, third_parties, vip_emails. | False |
| Password strength | The password strength to filter results by. | False |
| Detected malware | The detected info stealer malware family to filter results by \(e.g., agent_tesla, Lumma, VIDAR\). | False |
| GIRs | A comma-separated list of custom GIRs \(General Intelligence Requirements\), my_girs or company_pirs, to filter results by. | False |
| Password length (&gt;=) | Minimum total password length to filter results by. Must be greater than or equal to 0. | False |
| Password lowercase count (&gt;=) | Minimum number of lowercase characters in the password to filter results by. Must be greater than or equal to 0. | False |
| Password uppercase count (&gt;=) | Minimum number of uppercase characters in the password to filter results by. Must be greater than or equal to 0. | False |
| Password numbers count (&gt;=) | Minimum number of numeric characters in the password to filter results by. Must be greater than or equal to 0. | False |
| Password punctuation count (&gt;=) | Minimum number of punctuation characters in the password to filter results by. Must be greater than or equal to 0. | False |
| Password symbols count (&gt;=) | Minimum number of symbol characters in the password to filter results by. Must be greater than or equal to 0. | False |
| Password separators count (&gt;=) | Minimum number of separator characters in the password to filter results by. Must be greater than or equal to 0. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### intel471-credentials-get-indicators

***
Gets a preview of the indicators carried by the latest credentials, along with the incident each credential would produce. No state is persisted and nothing is created.

#### Base Command

`intel471-credentials-get-indicators`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| limit | The maximum number of credentials to read when building the preview. Default is 50. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Intel471Credentials.Indicators.value | String | The indicator value. |
| Intel471Credentials.Indicators.type | String | The indicator type — Email, Account, Domain, IP, IPv6, or Host. |
| Intel471Credentials.Indicators.score | Number | The reputation score applied to the indicator, derived from the Indicator Reputation parameter. |
| Intel471Credentials.Indicators.fields.firstseenbysource | Date | Timestamp when the credential was first observed by Intel471. |
| Intel471Credentials.Indicators.fields.lastseenbysource | Date | Timestamp when the credential was last observed by Intel471. |
| Intel471Credentials.Indicators.fields.tags | Unknown | Aggregated tags — malware families, affiliations, and the configured instance tags. |
| Intel471Credentials.Indicators.fields.trafficlightprotocol | String | The Traffic Light Protocol designation applied to the indicator. |
| Intel471Credentials.Indicators.fields.intel471infostealerantivirussoftware | String | Antivirus software detected on the machine infected by the info stealer. |
| Intel471Credentials.Indicators.fields.intel471infostealercomputerusername | String | Operating-system username logged in on the infected machine. |
| Intel471Credentials.Indicators.fields.intel471infostealerinfectiontimestamp | Date | Timestamp when the info stealer infection was recorded. |
| Intel471Credentials.Indicators.fields.intel471infostealerip | String | IP address of the machine infected by the info stealer. |
| Intel471Credentials.Indicators.fields.intel471infostealerisp | String | Internet service provider associated with the infected machine. |
| Intel471Credentials.Indicators.fields.intel471infostealermachineid | String | Unique identifier fingerprinted by the info stealer for the infected host. |
| Intel471Credentials.Indicators.fields.intel471infostealermalwarefamily | String | Family of info stealer malware that captured the credential. |
| Intel471Credentials.Indicators.fields.intel471infostealermalwareinstallpath | String | Filesystem path where the info stealer malware was installed. |
| Intel471Credentials.Indicators.fields.intel471infostealeros | String | Operating system reported for the machine infected by the info stealer. |
| Intel471Credentials.Indicators.fields.intel471infostealerpcname | String | Hostname \(PC name\) of the machine infected by the info stealer. |
| Intel471Credentials.Indicators.fields.intel471infostealerscreenshotpath | String | Path to the desktop screenshot captured by the info stealer. |
| Intel471Credentials.Indicators.fields.intel471infostealerversion | String | Version identifier reported by the info stealer malware. |

#### Command example

```!intel471-credentials-get-indicators limit=10```

#### Context Example

```json
{
    "Intel471Credentials": {
        "Indicators": [
            {
                "value": "victim@example.com",
                "type": "Email",
                "rawJSON": {
                    "id": "cred--00000000-0000-0000-0000-000000000001",
                    "last_updated_ts": "2026-06-20T10:00:00Z",
                    "activity": {
                        "first_seen_ts": "2026-06-01T00:00:00Z",
                        "last_seen_ts": "2026-06-20T00:00:00Z"
                    },
                    "data": {
                        "credential_login": "victim@example.com",
                        "credential_domain": "example.com",
                        "detection_domain": "example.com",
                        "affiliations": [
                            "my_employees"
                        ],
                        "info_stealer": {
                            "antivirus_software": [
                                "Defender"
                            ],
                            "computer_username": [
                                "jdoe"
                            ],
                            "infection_ts": [
                                "2026-06-19T12:00:00Z"
                            ],
                            "ip": [
                                "1.2.3.4",
                                "5.6.7.8"
                            ],
                            "isp": [
                                "ExampleISP"
                            ],
                            "machine_id": [
                                "m-1"
                            ],
                            "malware_family": [
                                "lumma"
                            ],
                            "malware_install_path": [
                                "C:/Users/jdoe/AppData/Roaming"
                            ],
                            "os": [
                                "Windows 11"
                            ],
                            "pc_name": [
                                "DESKTOP-XYZ"
                            ],
                            "screenshot_path": [
                                "screens/abc.png"
                            ],
                            "version": [
                                "1.2.3"
                            ]
                        },
                        "password": {
                            "strength": "weak"
                        }
                    }
                },
                "fields": {
                    "firstseenbysource": "2026-06-01T00:00:00Z",
                    "lastseenbysource": "2026-06-20T00:00:00Z",
                    "trafficlightprotocol": "AMBER",
                    "tags": [
                        "lumma",
                        "my_employees",
                        "Intel471"
                    ],
                    "intel471infostealerantivirussoftware": "Defender",
                    "intel471infostealercomputerusername": "jdoe",
                    "intel471infostealerinfectiontimestamp": "2026-06-19T12:00:00Z",
                    "intel471infostealerip": "1.2.3.4, 5.6.7.8",
                    "intel471infostealerisp": "ExampleISP",
                    "intel471infostealermachineid": "m-1",
                    "intel471infostealermalwarefamily": "lumma",
                    "intel471infostealermalwareinstallpath": "C:/Users/jdoe/AppData/Roaming",
                    "intel471infostealeros": "Windows 11",
                    "intel471infostealerpcname": "DESKTOP-XYZ",
                    "intel471infostealerscreenshotpath": "screens/abc.png",
                    "intel471infostealerversion": "1.2.3"
                },
                "score": 2
            },
            {
                "value": "example.com",
                "type": "Domain",
                "rawJSON": {
                    "id": "cred--00000000-0000-0000-0000-000000000001",
                    "last_updated_ts": "2026-06-20T10:00:00Z",
                    "activity": {
                        "first_seen_ts": "2026-06-01T00:00:00Z",
                        "last_seen_ts": "2026-06-20T00:00:00Z"
                    },
                    "data": {
                        "credential_login": "victim@example.com",
                        "credential_domain": "example.com",
                        "detection_domain": "example.com",
                        "affiliations": [
                            "my_employees"
                        ],
                        "info_stealer": {
                            "antivirus_software": [
                                "Defender"
                            ],
                            "computer_username": [
                                "jdoe"
                            ],
                            "infection_ts": [
                                "2026-06-19T12:00:00Z"
                            ],
                            "ip": [
                                "1.2.3.4",
                                "5.6.7.8"
                            ],
                            "isp": [
                                "ExampleISP"
                            ],
                            "machine_id": [
                                "m-1"
                            ],
                            "malware_family": [
                                "lumma"
                            ],
                            "malware_install_path": [
                                "C:/Users/jdoe/AppData/Roaming"
                            ],
                            "os": [
                                "Windows 11"
                            ],
                            "pc_name": [
                                "DESKTOP-XYZ"
                            ],
                            "screenshot_path": [
                                "screens/abc.png"
                            ],
                            "version": [
                                "1.2.3"
                            ]
                        },
                        "password": {
                            "strength": "weak"
                        }
                    }
                },
                "fields": {
                    "firstseenbysource": "2026-06-01T00:00:00Z",
                    "lastseenbysource": "2026-06-20T00:00:00Z",
                    "trafficlightprotocol": "AMBER",
                    "tags": [
                        "lumma",
                        "my_employees",
                        "Intel471"
                    ]
                },
                "score": 2
            }
        ]
    }
}
```

#### Human Readable Output

>### Indicators extracted from Intel471 Credentials
>
>|Value|Type|Incident|fields|
>|---|---|---|---|
>| victim@example.com | Email | Intel 471 Leaked Credential: victim@example.com @ example.com | firstseenbysource: 2026-06-01T00:00:00Z<br>lastseenbysource: 2026-06-20T00:00:00Z<br>trafficlightprotocol: AMBER<br>tags: lumma,<br>my_employees,<br>Intel471<br>intel471infostealerantivirussoftware: Defender<br>intel471infostealercomputerusername: jdoe<br>intel471infostealerinfectiontimestamp: 2026-06-19T12:00:00Z<br>intel471infostealerip: 1.2.3.4, 5.6.7.8<br>intel471infostealerisp: ExampleISP<br>intel471infostealermachineid: m-1<br>intel471infostealermalwarefamily: lumma<br>intel471infostealermalwareinstallpath: C:/Users/jdoe/AppData/Roaming<br>intel471infostealeros: Windows 11<br>intel471infostealerpcname: DESKTOP-XYZ<br>intel471infostealerscreenshotpath: screens/abc.png<br>intel471infostealerversion: 1.2.3 |
>| example.com | Domain | Intel 471 Leaked Credential: victim@example.com @ example.com | firstseenbysource: 2026-06-01T00:00:00Z<br>lastseenbysource: 2026-06-20T00:00:00Z<br>trafficlightprotocol: AMBER<br>tags: lumma,<br>my_employees,<br>Intel471 |
>| 1.2.3.4 | IP | Intel 471 Leaked Credential: victim@example.com @ example.com | firstseenbysource: 2026-06-01T00:00:00Z<br>lastseenbysource: 2026-06-20T00:00:00Z<br>trafficlightprotocol: AMBER<br>tags: lumma,<br>my_employees,<br>Intel471 |
>| 5.6.7.8 | IP | Intel 471 Leaked Credential: victim@example.com @ example.com | firstseenbysource: 2026-06-01T00:00:00Z<br>lastseenbysource: 2026-06-20T00:00:00Z<br>trafficlightprotocol: AMBER<br>tags: lumma,<br>my_employees,<br>Intel471 |
>| DESKTOP-XYZ | Host | Intel 471 Leaked Credential: victim@example.com @ example.com | firstseenbysource: 2026-06-01T00:00:00Z<br>lastseenbysource: 2026-06-20T00:00:00Z<br>trafficlightprotocol: AMBER<br>tags: lumma,<br>my_employees,<br>Intel471 |

## Breaking changes from the previous version of this integration - Intel471 Credentials

The integration changed from a feed to a fetch-incidents integration. Existing instances must be reconfigured after the upgrade — the differences below describe what changed.

### Fetch mode

The previous version was a feed and ran `fetch-indicators`; this version runs `fetch-incidents`. The **Fetch indicators** toggle is replaced by **Fetch incidents**, and **Feed Fetch Interval** by **Incidents Fetch Interval**. The feed-only parameters **Bypass exclusion list**, **Source Reliability**, **Indicator Expiration Method** and **Indicator Expiration Interval** were removed. **Indicator Reputation**, **Traffic Light Protocol Color** and **Tags** now apply only to the `intel471-credentials-get-indicators` preview.

### Indicators

The previous version created one indicator per credential (the login) from the integration itself. This version creates no indicators during the fetch: the **Intel 471 Leaked Credential** playbook extracts them from the incident with `extractIndicators`, which links each one to the incident. Indicator reputation, TLP and tags configured on the instance are therefore not applied to them, and the type of each extracted indicator follows the server's indicator extraction rules.

### Commands

#### The following commands were changed in this version

* *intel471-credentials-get-indicators* - now also reports the incident each previewed indicator's credential would produce, and previews the domain, IP and host indicators in addition to the login.

## Additional Considerations for this version

* The fetch returns its incidents to the server together with its stored position (`lastRun`), so the same credentials are not created as incidents twice.
* Indicator deduplication is the server's, not the integration's: the same login seen in a later credential is linked to the new incident as well.
