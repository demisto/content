This playbook submits a URL from a Cortex XDR issue to the ANY.RUN Cloud Sandbox for dynamic analysis in a Windows environment. It helps to automate malware detonation and behavior observation on Windows OS.

The playbook enables ANY.RUN queueing. When all slots are busy, it shows the queue ID and checks for an available slot. When the task starts, the detonation or queue step returns the interactive analysis link. Both paths then check for completion by task UUID. This requires Cortex XSOAR 6.2 or later or Cortex XSIAM.

For malicious or suspicious verdicts, the playbook posts the executive summary in the War Room, followed by the execution flow or, if unavailable, the attack chain. It then requests both HTML reports, first Tier1 and then full HTML. Each request has a 60-second timeout. If a request fails or times out, the playbook continues with the remaining steps, including IOC processing.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* AnyRunSandbox
* Cortex Core - IR

### Scripts

* GetInstances
* IsIntegrationAvailable
* Set

### Commands

* anyrun-detonate-url-windows
* anyrun-get-analysis-report
* anyrun-wait-for-analysis
* anyrun-get-analysis-verdict
* core-add-indicator-rule

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| Using | The name of the ANY.RUN Cloud Sandbox integration instance to use for running commands in this playbook. If left empty, and more than one instance is enabled, the playbook automatically selects the first active instance instead of running commands on every enabled instance. |  | Optional |
| AutoAddIOCsToXDR | Whether to automatically add malicious and suspicious ANY.RUN IOCs (Unknown reputation IOCs are always excluded) to Cortex XDR IOC rules. Set to "false" to disable. | true | Optional |
| obj_url | The target URL to submit to ANY.RUN. By default, this playbook uses the Cortex XDR normalized target URL field xdm.target.url \(${issue.xdmtargeturl}\). If your issue uses another URL field, such as xdm.network.http.url, override this input accordingly. Size range 5-512. Example: \(http/https\)://\(your-link\). | ${issue.xdmtargeturl} | Optional |
| env_locale | The operating system language. Use locale identifier or country name \(for example, "en-US" or "Brazil"\). Case insensitive. | en-US | Optional |
| env_bitness | The bitness of the operating system. Supports: 32, 64. | 64 | Optional |
| env_version | The version of the OS. Supports: 7, 10, 11. | 10 | Optional |
| env_type | The environment preset type. You can select \*\*development\*\* env for OS Windows 10 x64. For all other cases, \*\*complete\*\* env is required. | complete | Optional |
| opt_network_connect | Whether to enable network connection. | True | Optional |
| opt_network_fakenet | Whether to enable the FakeNet feature. | False | Optional |
| opt_network_tor | Whether to use TOR. | False | Optional |
| opt_network_geo | The TOR geo location option, for example US, AU. | fastest | Optional |
| opt_network_mitm | Whether to use the HTTPS MITM proxy. | False | Optional |
| opt_network_residential_proxy | Whether to use a residential proxy. | False | Optional |
| opt_network_residential_proxy_geo | The residential proxy geo location option, for example US, AU. | fastest | Optional |
| opt_privacy_type | The privacy settings. Supports: public, bylink, owner, byteam. | bylink | Optional |
| opt_timeout | The timeout value. Size range: 10-660. | 120 | Optional |
| opt_automated_interactivity | Whether to enable automated interactivity. | True | Optional |
| obj_ext_browser | The browser name. Supports: Google Chrome, Mozilla Firefox, Internet Explorer, Microsoft Edge. | Google Chrome | Optional |
| obj_ext_extension | Whether to change the extension to a valid one. | True | Optional |
| user_tags | Comma-separated tags for the new analysis, for example phishing,triage-1. Use up to 8 unique tags of 1–16 characters each. Only A–Z, a–z, 0–9, and hyphens are allowed. | | Optional |
| case_id | Existing Teamspace case ID. Overrides Create Case. Ignored when Teamspace is disabled. | | Optional |
| create_case | Create a new case if Case ID is empty. Ignored when Teamspace is disabled. | false | Optional |

## Playbook Outputs

---
| **Path** | **Description** | **Type** |
| --- | --- | --- |
| ANYRUN_DetonateUrlWindows.TaskID | The ANY.RUN task UUID. | String |
| ANYRUN_DetonateUrlWindows.SandboxURL | Link to the ANY.RUN analysis. | String |
| ANYRUN.SandboxAnalysisReportVerdict | The ANY.RUN verdict. | String |
| ANYRUN.IOCs | The IOCs extracted from the ANY.RUN report. | Unknown |
| ANYRUN.IOCDetails | The detailed IOC objects prepared for Cortex XDR indicator rules. | Unknown |

![ANYRUN Detonate URL Windows for XDR](../doc_files/ANYRUN_Detonate_URL_Windows_for_XDR.png)
