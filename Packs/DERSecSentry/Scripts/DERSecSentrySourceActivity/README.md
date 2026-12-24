Counts the DERSec Sentry issues from the source address of the current issue created in the time window before it, and the distinct DER devices they target. When both counts reach their thresholds, the source is likely a compromised engineering workstation or a scanning host rather than a single misbehaving device, and the script raises the current issue to High.

The script searches issues of type **DERSec Sentry Alert** whose **DERSec Sentry Source IP** field holds the address. The current issue is counted unless `source_ip` names a different address than the issue's own. The search reads up to 10,000 matching issues. A target device is identified by the **DERSec Sentry Device ID**, then the device name, then the destination address. The defaults (five Medium or higher detections against two or more devices in 60 minutes) match the **DERSec Sentry - Triage** playbook. The window ends at the current issue's creation time, so running the script again on an older issue counts the same detections as the run when the issue arrived. A window of several days searches many issues and can take minutes on a busy tenant.

## Script Data

---

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | DERSec Sentry |
| Cortex XSOAR Version | 6.10.0 |

## Used In

---
This script is used in the following playbooks and scripts.

* DERSec Sentry - Triage

## Inputs

---

| **Argument Name** | **Description** |
| --- | --- |
| source_ip | The source address to check. Default is the source address of the current issue. |
| window_minutes | How many minutes before the current issue's creation time to search. |
| min_detections | The number of detections from the source, including the current issue, that meets the threshold. |
| min_devices | The number of distinct target devices that meets the threshold. |
| min_severity | The lowest issue severity that counts as a detection. |
| raise_severity | Whether to raise the current issue to High when the thresholds are met. |

## Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| DERSecSentry.SourceActivity.SourceIP | The source address that was checked. | String |
| DERSecSentry.SourceActivity.WindowMinutes | How many minutes before the current issue's creation time the search read. | Number |
| DERSecSentry.SourceActivity.Detections | The number of DERSec Sentry issues from the source at or above the minimum severity, including the current issue. | Number |
| DERSecSentry.SourceActivity.Devices | The distinct target devices of those issues. | String |
| DERSecSentry.SourceActivity.Sites | The sites of those issues. | String |
| DERSecSentry.SourceActivity.Protocols | The protocols of those issues. | String |
| DERSecSentry.SourceActivity.IssueIDs | The IDs of those issues. | String |
| DERSecSentry.SourceActivity.ThresholdMet | Whether the detection and device counts both reached their thresholds. | Boolean |
| DERSecSentry.SourceActivity.SeverityRaised | Whether the script raised the current issue to High. | Boolean |
