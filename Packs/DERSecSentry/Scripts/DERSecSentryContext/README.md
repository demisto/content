Reads the DERSec Sentry context of the current issue from its custom fields and its description, fills the empty DERSec Sentry custom fields, writes a summary to the War Room, and returns the values in context.

The DERSec Sentry appends the context that has no standard issue field to the issue description as `key=value` pairs in square brackets, for example `Write outside the permitted range [sentry alert id=4711; site=Plant 7; protocol=SunSpec Modbus]`. The pack's correlation rules write their descriptions in the same form. A custom field that already has a value is never changed.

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

* DERSec Sentry - High Severity Response
* DERSec Sentry - Triage

## Inputs

---

| **Argument Name** | **Description** |
| --- | --- |
| update_fields | Whether to fill the empty DERSec Sentry custom fields of the current issue. |
| description | The text to read the Sentry context from. Default is the description of the current issue. |

## Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| DERSecSentry.Context.AlertID | The ID of the alert in the DERSec Sentry. | String |
| DERSecSentry.Context.Site | The site where the alert was raised. | String |
| DERSecSentry.Context.Sentry | The DERSec Sentry node that raised the alert. | String |
| DERSecSentry.Context.Protocol | The application protocol of the traffic that raised the alert. | String |
| DERSecSentry.Context.DeviceID | The ID of the target device in the DERSec Sentry inventory. | String |
| DERSecSentry.Context.DeviceName | The name of the target device. | String |
| DERSecSentry.Context.DeviceType | The type of the target device, for example PV inverter. | String |
| DERSecSentry.Context.RuleGroup | The rule group of the detection. | String |
| DERSecSentry.Context.SignatureID | The signature or rule ID of the detection. | String |
| DERSecSentry.Context.Category | The alert category. | String |
| DERSecSentry.Context.Action | The action the DERSec Sentry took. | String |
| DERSecSentry.Context.SourceIP | The source IP address. | String |
| DERSecSentry.Context.SourcePort | The source port. | Number |
| DERSecSentry.Context.DestinationIP | The destination IP address. | String |
| DERSecSentry.Context.DestinationPort | The destination port. | Number |
| DERSecSentry.Context.SentrySeverity | The severity reported by the DERSec Sentry, including Informational. | String |
| DERSecSentry.Context.MITRE | The MITRE ATT&CK techniques of the detection. | String |
| DERSecSentry.Context.Impact | The impact reported by the DERSec Sentry. | String |
| DERSecSentry.Context.Confidence | The confidence reported by the DERSec Sentry. | String |
| DERSecSentry.Context.Message | The alert message without the Sentry context. | String |
