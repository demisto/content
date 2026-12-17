# Crytica RDAi

Collect Crytica RDAi threat and performance alerts in Cortex XSIAM. This pack parses alerts into `crytica_alert_raw`, maps them to the Cortex Data Model (XDM), and provides correlation rules for file integrity and performance events.

## Requirements

- A Crytica RDAi deployment configured to send alerts to an HTTPS endpoint.
- A Cortex XSIAM tenant with HTTP log collection and permissions to manage parsing rules, data model rules, and correlation rules.
- An HTTP collector configured with vendor `crytica`, product `alert`, and dataset `crytica_alert_raw`.

## Configure collection

1. Create or select an HTTP collector in the target XSIAM tenant with the vendor, product, and dataset values listed above. Copy its endpoint and collector token.
2. Configure Crytica RDAi to send alerts to the collector endpoint using the raw collector token in the Authorization header. Keep the token in the sender's secure configuration.
3. Send one compact JSON object per alert/destination, with `Content-Type: application/json` and the raw collector token in `Authorization` (no scheme). The envelope contains `time`, `host`, `source`, `sourcetype`, `event`, and `fields`. Alert metadata belongs inside the `event` object; scan/module metadata belongs inside the `fields` object. Timestamps are numeric Unix seconds; `_time` is converted through microseconds to retain subsecond values. Alert/scan IDs are integers, while `event.id` and `event.signature_id` are numeric strings.
4. Install the Crytica RDAi content pack in Cortex XSIAM.
5. Enable the included correlation rules and send new alerts to verify collection and alert generation.

## Included rules

| Rule | Purpose |
|---|---|
| Crytica Alert Parsing Rule | Creates `crytica_*` columns, including statistical and optional network-location context, and derives the event timestamp. |
| Crytica Alert Modeling Rule | Maps alert, host, file/resource, observer, and scan context to XDM. |
| Crytica Threat Alerts | Selects `1004`, `1008`, `1016`, `1032`, `1064`, `1128`. Default: High/Tampering. |
| Crytica Performance Alert | Selects `2001`, `2002`, `2003`, `2004`. Default: Medium/Other. |

Both correlation rules run in real time and return `crytica_description` from `xdm.alert.description` for the generated alert description. The covered alert types and default severities are listed below. Severity is fixed by each rule. Suppression is disabled by default; configure suppression to suit the deployment's alert volume and duplicate-handling policy.

## Alert meanings

| ID | Meaning | XDM operation |
|---|---|---|
| 1004 | Element added | FILE_CREATE |
| 1008 | Element deleted | FILE_REMOVE |
| 1016 | Content modified | FILE_WRITE |
| 1032 | Permissions changed | AUDIT |
| 1064 | Owner or group changed | AUDIT |
| 1128 | Modification time changed | AUDIT |
| 2001 | Scan duration long | AUDIT |
| 2002 | Scan duration short | AUDIT |
| 2003 | Transmission duration long | AUDIT |
| 2004 | Transmission duration short | AUDIT |

Metadata changes use AUDIT rather than implying a content write; their specific alert name remains in `xdm.event.operation_sub_type`. Performance events have empty file fields in the payload; the model normalizes those to null and avoids assigning a filesystem resource type without a target path.

Statistical values (`measurement_type`, measured/quartile/IQR/min/max values, and sample size) are available as parsed `crytica_*` fields. The performance drilldown includes them. Optional network-location values are preserved in parsed columns without assuming that a location IP is the endpoint IP.

## Verify installation

Send a new threat event and a new performance event, then check raw parsing:

```xql
dataset = crytica_alert_raw
| filter crytica_alert_id != null
| fields _time, crytica_alert_id, crytica_alert_type_id, crytica_alert_message
```

Check modeled data:

```xql
datamodel dataset = crytica_alert_raw
| filter xdm.alert.original_alert_id != null
| fields _time, xdm.alert.original_alert_id, xdm.alert.original_threat_id,
         xdm.alert.name, xdm.alert.description, xdm.alert.severity,
         xdm.target.host.hostname, xdm.session_context_id
```

Run each installed correlation query in XQL Search, then confirm that new ingestion generates the corresponding alert. Verify the description, intended severity/category, mapped fields, and drilldown. A successful search alone does not demonstrate real-time alert generation.

## Troubleshooting

If parsed fields are missing, check the collector's vendor/product metadata, parsing-rule status, and newly ingested payload structure. If data is present but no correlation alert appears, verify that the applicable rule is enabled, the event's alert type is listed above, and the event arrived after the rule was enabled. Check suppression settings.

If the alert description is empty, confirm the installed query returns `crytica_description` and that `xdm.alert.description` is populated. Drilldown depends on `xdm.alert.original_alert_id` appearing in the correlation result and substituting correctly.

## Support

Contact Crytica at **support@cryticasecurity.com**.
