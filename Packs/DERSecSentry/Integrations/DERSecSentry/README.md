Reads DERSec Sentry detections, sites, devices and CVE findings from distributed energy resource (DER) sites. Fetches detections as issues of the DERSec Sentry Alert type, and in Cortex XSIAM can also send them as events to the dersec_sentry_raw dataset.
It works with DERSec Sentry releases whose API accepts access tokens. All commands are read-only.

## Before you start

- **Credential**: an administrator of your organization creates an access token on the **Access Tokens** page of the DERSec Sentry. Give it `alerts:read` to fetch detections and run the alert and finding commands, and `assets:read` for the site, device and CVE commands. To use OAuth 2.0 client credentials instead, ask your DERSec contact for a client ID, client secret and token endpoint.
- **API base URL**: `https://rulesapi.dersec.io/v1` for the DERSec Sentry cloud. For a standalone Sentry, use its own API address, for example `https://sentry.example.com/api`, and set **Sentry deployment IDs**.
- **Rate limit**: every request counts against the credential's per-minute limit. When the API answers that the limit is reached, the integration waits for the time the API asks before it reads again.

## Fetching

- **Fetch incidents** (Cortex XSIAM and Cortex XSOAR): each detection at or above **Minimum severity of incidents to fetch** becomes an issue (an incident in Cortex XSOAR) of the **DERSec Sentry Alert** type, classified and mapped by the pack's classifier and mapper, with the pack's layout and **DERSec Sentry - Triage** playbook. If the DERSec Sentry also creates issues itself through its Cortex XSIAM connector, use one of the two, not both, or each detection raises two issues.
- **Fetch events** (Cortex XSIAM only, optional): detections are also stored as OCSF Detection Findings in the `dersec_sentry_raw` dataset for XQL search. Fill the dataset with either this integration or the Sentry's HTTP Log Collector connector, not both, or each detection is stored twice. Parsing and modeling rules for the dataset are available from DERSec (see the pack README). The two fetches keep separate positions, so both can be enabled.

The integration reads the Sentry's findings feed, which delivers each stored detection once, in order, and keeps its position for each Sentry deployment. A detection that is read twice, for example after a fetch is retried, is dropped.

## Configure DERSec Sentry in Cortex


| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| API base URL | The DERSec Sentry API. For a standalone Sentry, use its own API address, for example https://sentry.example.com/api. | True |
| Authentication method | An access token, or an OAuth 2.0 client ID and secret exchanged at the token endpoint for a short-lived access token. | True |
| Access Token | An access token created on the Access Tokens page of the DERSec Sentry. Used with the Access token method. | False |
| Client ID | Used with the OAuth 2.0 client credentials method. | False |
| Client Secret |  | False |
| Token endpoint | The OAuth 2.0 token endpoint, as an HTTPS URL or as a path on the host of the API base URL. Used with the OAuth 2.0 client credentials method. | False |
| OAuth 2.0 scope | Space-separated scopes to request with client credentials, for example "alerts:read assets:read". Leave empty to receive the client's default scopes. | False |
| Sentry deployment IDs | A comma-separated list of the Sentry deployments to read. Leave empty to read every deployment the credential reaches. A standalone Sentry needs its deployment ID here. | False |
| Trust any certificate (not secure) |  | False |
| Use system proxy settings |  | False |
| First fetch time | How far back the first fetch reads, for example "24 hours" or "2026-11-01T00:00:00Z". Later fetches continue from where the previous one stopped. | False |
| Findings per request | How many stored alerts each findings feed request reads, from 1 to 500. | False |
| Fetch events |  | False |
| Events Fetch Interval |  | False |
| Maximum number of events per fetch | The fetch reads whole feed pages, so one fetch can return up to one page more than this number. | False |
| Fetch incidents |  | False |
| Incident type |  | False |
| Incidents Fetch Interval |  | False |
| Maximum number of incidents per fetch | The fetch reads whole feed pages, so one fetch can return up to one page more than this number. | False |
| Minimum severity of incidents to fetch |  | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### dersec-sentry-alert-list

***
Lists the alerts of a Sentry deployment, newest first by default.

#### Base Command

`dersec-sentry-alert-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sentry_id | The Sentry deployment to read. Required when the credential reaches more than one deployment. | Optional | 
| limit | The maximum number of alerts to return, from 1 to 500. Default is 50. | Optional | 
| offset | The number of alerts to skip, for paging. Default is 0. | Optional | 
| hours | Return only alerts from the last number of hours, up to 8760. | Optional | 
| severity | Return only alerts in this severity band. Possible values are: info, low, medium, high, critical. | Optional | 
| alert_type | Return only alerts of this type. | Optional | 
| rule_group | Return only alerts raised by rules in this rule group. | Optional | 
| site_id | Return only alerts from this site. | Optional | 
| search | Return only alerts whose text contains this value. | Optional | 
| sort | The sort order of the alert time. Possible values are: desc, asc. Default is desc. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DERSecSentry.Alert.id | Number | The alert ID. | 
| DERSecSentry.Alert.sentry_id | String | The Sentry deployment that holds the alert. | 
| DERSecSentry.Alert.timestamp | Date | The time the Sentry raised the alert. | 
| DERSecSentry.Alert.alert_type | String | The alert type. | 
| DERSecSentry.Alert.rule_name | String | The name of the rule that raised the alert. | 
| DERSecSentry.Alert.rule_group | String | The rule group of the rule that raised the alert. | 
| DERSecSentry.Alert.severity | Number | The severity the Sentry stored for the alert. | 
| DERSecSentry.Alert.message | String | The alert message. | 
| DERSecSentry.Alert.site_id | String | The site of the alert. | 
| DERSecSentry.Alert.device_id | String | The device the alert is about. | 
| DERSecSentry.Alert.device_type | String | The type of the device the alert is about. | 
| DERSecSentry.Alert.signature_id | String | The network signature that matched, for a network signature alert. | 
| DERSecSentry.Alert.suppressed | Boolean | Whether an operator suppressed the alert. | 

### dersec-sentry-finding-list

***
Lists the OCSF findings of a Sentry deployment. Detection Findings (class 2004) are the alerts, Vulnerability Findings (class 2002) describe vulnerable devices, and Incident Findings (class 2005) are the Sentry's incidents.

#### Base Command

`dersec-sentry-finding-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sentry_id | The Sentry deployment to read. Required when the credential reaches more than one deployment. | Optional | 
| class_uid | Return only findings of this OCSF class. Possible values are: 2002, 2004, 2005. | Optional | 
| hours | The lookback for Detection Findings, in hours, up to 8760. Default is 24. | Optional | 
| limit | The maximum number of findings per class, from 1 to 500. Default is 50. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DERSecSentry.Finding.sentry_id | String | The Sentry deployment that holds the finding. | 
| DERSecSentry.Finding.class_uid | Number | The OCSF class of the finding. | 
| DERSecSentry.Finding.time | Unknown | The finding time, in epoch milliseconds for Detection Findings. | 
| DERSecSentry.Finding.severity | String | The finding severity. | 
| DERSecSentry.Finding.finding_info.uid | String | The finding ID. | 
| DERSecSentry.Finding.finding_info.title | String | The finding title. | 
| DERSecSentry.Finding.finding_info.desc | String | The finding description. | 
| DERSecSentry.Finding.evidences | Unknown | The network evidence of the finding. | 
| DERSecSentry.Finding.resources | Unknown | The devices the finding is about. | 
| DERSecSentry.Finding.unmapped | Unknown | Sentry context of the finding, such as the site name and rule group. | 

### dersec-sentry-site-list

***
Lists the sites of a Sentry deployment.

#### Base Command

`dersec-sentry-site-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sentry_id | The Sentry deployment to read. Required when the credential reaches more than one deployment. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DERSecSentry.Site.sentry_id | String | The Sentry deployment of the site. | 
| DERSecSentry.Site.site_id | String | The site ID. | 
| DERSecSentry.Site.site_name | String | The site name. | 
| DERSecSentry.Site.cidrs | String | The IP ranges declared for the site. | 
| DERSecSentry.Site.metadata | Unknown | The metadata stored for the site. | 

### dersec-sentry-device-list

***
Lists the devices of a Sentry deployment, one page at a time.

#### Base Command

`dersec-sentry-device-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sentry_id | The Sentry deployment to read. Required when the credential reaches more than one deployment. | Optional | 
| site_id | A comma-separated list of sites to return devices from. | Optional | 
| search | Return only devices whose name, address or identity contains this value. | Optional | 
| device_class | A comma-separated list of device classes to return. | Optional | 
| vendor | A comma-separated list of vendors to return. | Optional | 
| protocol | A comma-separated list of protocols to return. | Optional | 
| page | The page number, starting at 1. Default is 1. | Optional | 
| page_size | The number of devices per page, from 1 to 500. Default is 50. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DERSecSentry.Device.sentry_id | String | The Sentry deployment of the device. | 
| DERSecSentry.Device.id | String | The device ID. | 
| DERSecSentry.Device.name | String | The device name. | 
| DERSecSentry.Device.site_id | String | The site of the device. | 
| DERSecSentry.Device.site_name | String | The name of the site of the device. | 
| DERSecSentry.Device.primary_ip | String | The primary IP address of the device. | 
| DERSecSentry.Device.mac_address | String | The MAC address of the device. | 
| DERSecSentry.Device.type | String | The device type. | 
| DERSecSentry.Device.device_type_display | String | The device type as the Sentry shows it. | 
| DERSecSentry.Device.device_class | String | The device class. | 
| DERSecSentry.Device.vendor | String | The device vendor. | 
| DERSecSentry.Device.protocols | Unknown | The protocols the device uses. | 
| DERSecSentry.Device.purdue_level | Number | The Purdue model level of the device. | 
| DERSecSentry.Device.cpe | String | The CPE name the device was matched on for CVE enrichment. | 
| DERSecSentry.Device.vulnerabilities | Unknown | The CVEs matched to the device. | 

### dersec-sentry-device-get

***
Gets the detail of one device.

#### Base Command

`dersec-sentry-device-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sentry_id | The Sentry deployment to read. Required when the credential reaches more than one deployment. | Optional | 
| site_id | The site of the device. | Required | 
| device_id | The device ID. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DERSecSentry.Device.sentry_id | String | The Sentry deployment of the device. | 
| DERSecSentry.Device.site_id | String | The site of the device. | 
| DERSecSentry.Device.id | String | The device ID. | 
| DERSecSentry.Device.name | String | The device name. | 
| DERSecSentry.Device.primary_ip | String | The primary IP address of the device. | 
| DERSecSentry.Device.mac_address | String | The MAC address of the device. | 
| DERSecSentry.Device.device_type_display | String | The device type as the Sentry shows it. | 
| DERSecSentry.Device.vendor | String | The device vendor. | 
| DERSecSentry.Device.product | String | The device product. | 
| DERSecSentry.Device.version | String | The device version. | 
| DERSecSentry.Device.firmware_version | String | The device firmware version. | 
| DERSecSentry.Device.serial_number | String | The device serial number. | 
| DERSecSentry.Device.device_class | String | The device class. | 
| DERSecSentry.Device.purdue_level | Number | The Purdue model level of the device. | 
| DERSecSentry.Device.criticality | Number | The criticality of the device. | 
| DERSecSentry.Device.protocols | Unknown | The protocols the device uses. | 
| DERSecSentry.Device.first_seen | Date | When the Sentry first saw the device. | 
| DERSecSentry.Device.last_seen | Date | When the Sentry last saw the device. | 

### dersec-sentry-cve-finding-list

***
Lists the CVEs matched to the devices of a Sentry deployment, highest CVSS score first.

#### Base Command

`dersec-sentry-cve-finding-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sentry_id | The Sentry deployment to read. Required when the credential reaches more than one deployment. | Optional | 
| site_id | Return only findings from this site. | Optional | 
| device_id | Return only findings for this device. | Optional | 
| min_cvss | Return only findings with at least this CVSS score, from 0 to 10. | Optional | 
| limit | The maximum number of findings to return, from 1 to 5000. Default is 50. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DERSecSentry.CVEFinding.sentry_id | String | The Sentry deployment of the finding. | 
| DERSecSentry.CVEFinding.site_id | String | The site of the device. | 
| DERSecSentry.CVEFinding.device_id | String | The device ID. | 
| DERSecSentry.CVEFinding.cve_id | String | The CVE ID. | 
| DERSecSentry.CVEFinding.ip | String | The IP address of the device. | 
| DERSecSentry.CVEFinding.cvss_score | Number | The CVSS score. | 
| DERSecSentry.CVEFinding.is_kev | Boolean | Whether the CVE is in the Known Exploited Vulnerabilities catalog. | 
| DERSecSentry.CVEFinding.epss_score | Number | The EPSS score. | 
| DERSecSentry.CVEFinding.cwe_id | String | The CWE ID. | 
| DERSecSentry.CVEFinding.summary | String | The CVE summary. | 
| DERSecSentry.CVEFinding.tier | String | How the CVE was matched to the device. | 
| DERSecSentry.CVEFinding.provenance | String | The source of the finding. | 
| DERSecSentry.CVEFinding.first_seen_utc | Date | When the finding was first recorded. | 
| DERSecSentry.CVEFinding.last_seen_utc | Date | When the finding was last confirmed. | 

### dersec-sentry-get-events

***
Reads detections from the findings feed of a Sentry deployment without changing the fetch position. Use this command for development and debugging only, as it can produce duplicate events and counts against the API rate limit.

#### Base Command

`dersec-sentry-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sentry_id | The Sentry deployment to read. Required when the credential reaches more than one deployment. | Optional | 
| since | The time to read from, for example "1 hour" or "2026-11-01T00:00:00Z". Default is 1 hour. | Optional | 
| limit | The maximum number of stored alerts to read, from 1 to 500. Default is 10. | Optional | 
| should_push_events | Whether to send the events to the dersec_sentry_raw dataset (Cortex XSIAM only). Possible values are: true, false. Default is false. | Optional | 

#### Context Output

There is no context output for this command.
