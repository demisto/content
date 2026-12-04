# Dataminr CTTI

Dataminr CTTI brings Dataminr's tailored, real-time threat intelligence into Cortex XSIAM, so the alerts that match your saved searches, your companies and your own telemetry reach an analyst with the context to act on them.

## What does this pack do?

### From Insight to Response

Every CTTI alert lands in an XSIAM dataset you can query and join. Correlation rules turn the matches that matter into issues, and each issue carries Dataminr's live brief, intel agents, predictive intelligence and the cyber entities behind the alert.

### Key Use Cases

- Asset Exposure: Raise an issue when a CTTI alert names a company or asset you track.
- Indicator Matching: Surface CTTI IP addresses seen in your endpoint network events.
- Vulnerability Prioritization: Match CTTI vulnerabilities against the CVEs present on your endpoints.
- Threat Intelligence Management: Create TIM indicators (malware, threat actors, CVEs, IPs, URLs, hashes) from every alert.

## What you get

- **Every CTTI alert lands in a dataset.** The Event Collector writes alerts to `dataminr_ctti_raw`, and the modeling rule maps them to XDM, so you can query and join CTTI data in XQL.
- **CTTI entities feed Threat Intelligence Management (TIM).** With **Create TIM Indicators** on (the default), the collector also creates TIM indicators from the same alerts, so CTTI matches your own traffic without anyone running a lookup.
- **Correlation rules decide what becomes an issue.** The collector never creates issues itself. The pack hands out three example rules for you to import (see [Setup](#setup)).
- **Every issue is enriched** (once its playbook trigger is on). A playbook fills the issue with the live brief, intel agents, predictive intelligence, match reasons, media and one table per entity type, and links the alert's TIM indicators to the issue.

| Item | Purpose |
| --- | --- |
| Dataminr CTTI Event Collector | Writes CTTI alerts and alert updates to `dataminr_ctti_raw` and creates the TIM indicators. Commands: `dataminrctti-get-events`, `dataminrctti-saved-searches-get`, `dataminrctti-alerts-get`, `dataminrctti-match-reasons-get`, `dataminrctti-real-time-intelligence-get`, `dataminrctti-indicators-get`, `dataminrctti-entity-get`, `dataminrctti-entity-bulk-get`, plus the lookup commands `ip`, `url`, `file`, `cve`, `dataminrctti-malware-enrich` and `dataminrctti-threat-actor-enrich`. |
| `DataminrCTTICorrelationRules` script | Hands out the three example correlation rules as files to import, with the setup steps for each. |
| Issue fields, layout, playbook and trigger | The **Dataminr CTTI Issue Layout** (Incident Info, Alert Data, Cyber Context), the `DataminrCTTIEnrichIssue` script and the **Enrich Issue - Dataminr CTTI** playbook that fill it, and the `DataminrCTTIRelatedIssues` layout section. The trigger ships disabled. |
| Dashboard | **Dataminr CTTI**: an overview of the CTTI alerts in `dataminr_ctti_raw`. |
| Parsing rule | Sets `_time` from the CTTI `alertTimestamp`. |
| Modeling rule | Maps CTTI fields to XDM. |

## Before you start

- **A CTTI API key from a dedicated service account.** Keys belong to a user. They expire (they are JWTs with a fixed expiry) and cannot be refreshed. The first-fetch backfill uses CTTI's search, and each backfill page saves a "recent" search in the key owner's CTTI account, so a dedicated account keeps your own history clean.
- **Saved searches with the public API stream turned on.** Every saved search you want must have **Public API alerts stream** enabled in CTTI. Without it, the search contributes nothing.
- **Data for the rules you want.** Each correlation rule joins CTTI alerts with data that only your tenant has:

| Rule | Raises an issue when | Needs |
| --- | --- | --- |
| Monitored Organisation Named in Critical or High Alert | A CTTI alert names one of your organizations. | A lookup dataset `dataminr_ctti_assets` that you create (see [Create the monitored organisation lookup](#create-the-monitored-organisation-lookup)). |
| Vulnerability Matching Asset Inventory | A CVE in a CTTI alert is on one of your endpoints. | Cortex agents with vulnerability assessment (`va_endpoints`). |
| Indicator Observed In Telemetry | An IP address in a CTTI alert shows up in your endpoint network events. | Cortex agents sending network events (`xdr_data`). |

**Authentication:** CTTI uses a static bearer API key. The CTTI API has no token endpoint.

## Setup

Do these in order. Every step is needed except the lookup, which only the Monitored Organisation rule uses, and the last step, which is optional.

### Configure the Event Collector

1. Open **Settings > Configurations > Data Collection > Data Sources & Integrations**, find **Dataminr CTTI Event Collector** and add an instance.
2. Fill in the settings below, then select **Test**. The test runs a real fetch, so it also proves the key and the saved searches.
3. Save. After the first fetch (5 minutes by default), check that alerts arrive: `dataset = dataminr_ctti_raw | sort desc _time | limit 10`.

| Setting | What to enter |
| --- | --- |
| Server URL | Your CTTI API URL. It **must end in `/api`**, for example `https://demo.ctti.us.dataminr.com/api`. Without it, every request returns 404. |
| API Key | The service account's CTTI API key. |
| Saved Searches | The saved searches to stream. Leave empty for every stream-enabled saved search (the first-fetch backfill covers all of the key's saved searches). |
| Fetch Events | On. |
| Create TIM Indicators | On (default). The issue enrichment links these indicators, so leave it on. |
| Everything else | The defaults are fine to start. See [Volume and cost](#volume-and-cost) for the settings that change ingest size. |

When a key is rejected (401), the collector stops fetching and shows an error in the instance health. It checks the key once per fetch and resumes, with no gap, as soon as the key works again or you enter a new one.

### Adopt the playbook and turn on its trigger

1. Pack playbooks are read-only catalog entries, and XSIAM will not run one until you adopt it: **Investigation & Response > Automation > Playbooks > Playbook Catalog**, search `Dataminr CTTI`, then **Adopt this playbook** on **Enrich Issue - Dataminr CTTI**. Re-adopt after each pack upgrade to pick up changes.
2. Open **Investigation & Response > Automation > Automation Rules**. If **Enrich Issue - Dataminr CTTI** is not listed, select **View Recommendations** and add it. Make sure it is **Enabled** (it ships disabled). It runs the playbook on every issue from the `dataminr_ctti_raw` dataset (tag `DS:dataminr/ctti`). Turn it on before you enable a correlation rule, so the first issues are enriched too.

### Create the monitored organisation lookup

Only for the Monitored Organisation rule. It matches the alert's company names against your own list, and a content pack cannot ship a lookup dataset, so create it once:

1. Make a CSV file with one column, `org_name`, and one organization per row, spelled the way CTTI names it (check `matched_companies` in `dataminr_ctti_raw` for the exact spelling). Include suppliers and vendors you track: the rule fires for any organization in the list.

   ```
   org_name
   Microsoft Corporation
   GitHub, Inc.
   ```

2. Open **Settings > Configurations > Data Management > Dataset Management**, add a **Lookup** dataset named `dataminr_ctti_assets`, and upload the file.
3. Check it with XQL: `dataset = dataminr_ctti_assets | fields org_name`.
4. To add or remove organizations later, upload the file again. The rule reads the lookup on every run.

### Import the correlation rules

The pack does not install correlation rules: each one needs data only your tenant has, and a content pack cannot ship a rule turned off. The `DataminrCTTICorrelationRules` script hands them out as files instead, and creates nothing on your tenant.

1. Run `!DataminrCTTICorrelationRules` in the **Playground** (Investigation & Response > Automation > Playground) or in any issue's War Room. It lists the three rules and what each one needs.
2. Run it again with the rule you want, for example `!DataminrCTTICorrelationRules name="Vulnerability Matching Asset Inventory"` (or `name=all`). It returns that rule's steps, including a query that checks you have its data, and right below them the rule as a `.json` file.
3. Follow the steps, select **Download** on the file entry, then open **Threat Management > Detection Rules > Correlations > Import** and choose it.
4. The rule arrives **disabled**. Open it, check the settings, and enable it.

Without a rule, CTTI alerts still land in `dataminr_ctti_raw` and TIM indicators are still created, but no issues are raised. The rules are described in full in [Correlation rules](#correlation-rules).

### Check the first issue

When a rule raises its first issue:

1. Open the issue. It uses the **Dataminr CTTI Issue Layout** (Incident Info, Alert Data, Cyber Context).
2. On **Alert Data**, the **Alert Info** card must show the **Dataminr CTTI Alert ID** and **External Link**. If they are empty, the rule's issue field mapping was changed or lost (see [If you change a rule](#if-you-change-a-rule)).
3. **Alert Data** shows the live brief and intel agents, **Cyber Context** shows the entity tables, and Incident Info lists the linked indicators. The War Room has a **Dataminr CTTI enrichment** entry listing each step's result.

### Keep the alert link out of the issue's indicators (optional)

When an issue is created, XSIAM extracts the CTTI alert's own link from the **External Link** field and adds it to the issue as a URL indicator and a Domain indicator, both with verdict Unknown. These are not threat intelligence. XSIAM skips any value on its Exclusion List, so one entry stops this. The External Link field and the "View in Dataminr CTTI" links on the issue are not affected.

1. Find your CTTI host: the **Server URL** of the Event Collector instance without `https://` and `/api`, for example `demo.ctti.us.dataminr.com`.
2. Go to **Settings > Configurations > Object Setup > Indicators > Exclusion List** and add an excluded indicator:
   - **Value:** the expression below, with your host in place of `demo\.ctti\.us\.dataminr\.com`. Put a `\` before each dot.

     ```
     (?i)^(https?://)?demo\.ctti\.us\.dataminr\.com([/:?#]|$)
     ```

   - **Use Regex:** on.
   - **Indicator types:** URL and Domain.
   - **Reason:** for example `Dataminr CTTI alert link`.
3. Delete the ones already extracted: on **Indicators**, search for your host and delete its URL and Domain indicators with verdict Unknown. The Exclusion List only applies to new issues.

The expression matches the host with or without `https://`, followed by a path or nothing. It does not match a longer host that only starts with yours, such as `demo.ctti.us.dataminr.com.example.net`.

The Exclusion List applies to every source on the tenant, not only this pack, so keep the entry to your CTTI host. Do not exclude the **Source URL** or links in the **Source Text**. The source is a news site or social media post that other sources may also report, and links in the source text can be real indicators.

## How issues are enriched

Issues raised by your Dataminr CTTI correlation rules use the **Dataminr CTTI Issue Layout**: **Incident Info** (case details, work plan, notes, timeline, investigation data, closing, indicators, and related issues: the other issues from the same CTTI event), **Alert Data** (live brief and intel agents; alert info and predictive intelligence; source, mitigations and media; matched saved searches, alert topics and match reasons; then location) and **Cyber Context** (one table each for threat actors, malware, the malware YARA rules, vulnerabilities, IP addresses with ASNs, URLs and hashes, plus the matched companies).

The `DataminrCTTIEnrichIssue` script fills those fields from the Event Collector commands, and the **Enrich Issue - Dataminr CTTI** playbook runs it. The layout rule and the playbook trigger match on the source dataset tag `DS:dataminr/ctti`, not on the issue name, so your own rules on `dataminr_ctti_raw` get the layout and the enrichment too. You can also run the playbook by hand from an issue's War Room with `!setPlaybook name="Enrich Issue - Dataminr CTTI"`, or run the script directly.

What the script writes, and what it needs from the rule:

| Fields | Source | Needs on the issue |
| --- | --- | --- |
| Live Brief, Intel Agents, Intel Agents Timestamp, Predictive Intelligence, Mitigations | `dataminrctti-real-time-intelligence-get` | `eventid`. Some CTTI alerts have no event id, and those get no real-time intelligence. |
| Match Reasons (one section per matched saved search) | `dataminrctti-match-reasons-get` | `Dataminr CTTI Alert ID` and `Dataminr CTTI Matched Saved Searches` |
| Vulnerability, Threat Actor, Malware, IP Address, URL, ASN and Hash tables, Malware YARA Rules | `dataminrctti-entity-bulk-get` (one batched call per entity type) | The `Dataminr CTTI Entity ...` id fields |
| Media | `dataminrctti-alerts-get alert_id=...` | `Dataminr CTTI Alert ID` |
| Linked indicators (Indicators card) | `associateIndicatorsToAlert`, one call | The entity id fields, and **Create TIM Indicators** on so the indicators exist |

The playbook also passes the issue's External Link, which the script uses for the "View in Dataminr CTTI" links. Each step in the script is independent: a missing input only skips that step.

**Which indicators appear on the issue:** two kinds.

- **CTTI entities**, linked by the script (source `API`). These are the vulnerabilities, IPs, URLs and hashes Dataminr tagged on the alert.
- **Extracted values**, verdict `Unknown`. When the rule raises the issue, XSIAM's indicator extraction reads the issue's own mapped fields and pulls out anything that looks like an indicator: links in the Source Text, the Source URL, and the External Link (the CTTI alert's own domain and URL). These are not CTTI intelligence. To stop the alert's own link being extracted, add your CTTI host to the Exclusion List (see [Keep the alert link out of the issue's indicators](#keep-the-alert-link-out-of-the-issues-indicators-optional)). For the Source URL and Source Text, the only way is to stop mapping those fields, which also empties them on the layout.

## Correlation rules

The files that `!DataminrCTTICorrelationRules` hands out contain exactly these settings, so you can also build a rule by hand from them.

All three rules fire only for CTTI alerts at High or Critical severity (`severity_level >= 3`). Each rule first keeps only the newest copy of each alert (`dedup alert_id by desc updated_at`). The issue is **High**, or **Critical** for a Critical CTTI alert. XSIAM opens a case for every issue at Medium or above, so each issue opens a case. Issues are named with the alert headline, and the alert description is the headline plus one line about why the rule fired. The CTTI alert link is in the External Link field. The `✨` marker means the alert has intel agents; the query adds it to the issue name from the dataset column `has_intel_agents`.

**A query that names a dataset that does not exist is rejected.** Create `dataminr_ctti_assets` before you import the Monitored Organisation rule.

### Settings shared by all three rules

| Setting | Value |
| --- | --- |
| Action | Generate alert (issue) |
| Rule type | XQL, scheduled |
| Time schedule | Hourly |
| Time frame | 24 hours |
| Severity | User defined: the `ctti_severity` column of the query (`critical` or `high`) |
| Alert name | `$alert_title` |
| Alert category | DISCOVERY |
| Suppression | On, 24 hours (the platform maximum), on the field `alert_id` |
| Mapping | Custom. Map the issue fields below |

Map these issue fields (field, then the query column that fills it). Every rule must map them, so the layout, script and playbook work:

| Issue field (CLI name) | Query column |
| --- | --- |
| `externallink` | `alert_url` |
| `eventid` | `event_id` |
| `dataminrcttialertid` | `alert_id` |
| `dataminrcttialertseverity` | `severity_name` |
| `dataminrcttialerttopics` | `topic_list` |
| `dataminrcttientityvulnerabilities` | `entity_vulnerability` |
| `dataminrcttientitythreatactors` | `entity_threatActor` |
| `dataminrcttientitymalware` | `entity_malware` |
| `dataminrcttientityipaddresses` | `entity_ipAddress` |
| `dataminrcttientityurls` | `entity_url` |
| `dataminrcttientityasns` | `entity_asOrg` |
| `dataminrcttientityhashes` | `entity_hashValue` |
| `dataminrcttimatchedsavedsearches` | `search_list` |
| `dataminrcttialerttimestamp` | `alert_time_text` |
| `dataminrcttisourcename` | `source_name` |
| `dataminrcttisourceurl` | `source_url` |
| `dataminrcttisourcechannels` | `source_channel_list` |
| `dataminrcttisourcetext` | `source_text` |
| `dataminrcttieventlocationname` | `location_name` |
| `dataminrcttieventlocationcoordinates` | `location_coords` |
| `dataminrcttieventlocationradius` | `location_radius` |
| `dataminrcttieventlocationplaces` | `location_place_list` |

### Monitored Organisation Named in Critical or High Alert

Raises an issue when a Dataminr CTTI alert at High or above names an organization listed in your own lookup dataset dataminr_ctti_assets (column org_name). Create that lookup dataset before importing this rule; the import is rejected without it.

| Setting | Value |
| --- | --- |
| Rule name | `Dataminr CTTI - Monitored Organisation Named in Critical or High Alert` |
| Schedule (cron) | `0 * * * *` (Hourly, at the start of the hour) |
| Alert description | `$headline`<br>`Matched company: $matched_company (your dataminr_ctti_assets lookup). Topics: $topic_list. Saved searches: $search_list.` |
| Extra issue fields | `dataminrcttimatchedcompanies` = `matched_company` |

Drill-down query:

```
dataset = dataminr_ctti_raw | filter alert_id = "$alert_id" | sort desc _time | fields _time, source_log_type, severity_name, headline, matched_companies, topics, matched_searches, alert_url, source_url
```

XQL query:

```
dataset = dataminr_ctti_raw
| dedup alert_id by desc updated_at
| filter severity_level >= 3 and matched_companies != null
| alter companies_arr = json_extract_scalar_array(matched_companies, "$")
| arrayexpand companies_arr
| alter matched_company = companies_arr
| join type = inner (dataset = dataminr_ctti_assets | fields org_name) as orgs orgs.org_name = matched_company
| alter topic_list = arraystring(json_extract_scalar_array(topics, "$"), ", "), search_list = arraystring(json_extract_scalar_array(matched_searches, "$"), ", ")
| alter topic_list = if(topic_list = null or topic_list = "", "none", topic_list), search_list = if(search_list = null or search_list = "", "none", search_list)
| alter source_channel_list = arraystring(json_extract_scalar_array(source_channels, "$"), ", "), location_place_list = arraystring(json_extract_scalar_array(location_places, "$"), ", "), alert_time_text = format_timestamp("%Y-%m-%dT%H:%M:%SZ", alert_timestamp), location_coords = if(latitude != null and longitude != null, concat(to_string(latitude), ", ", to_string(longitude)), null), alert_title = if(has_intel_agents = true, concat("✨ ", headline), headline)
| comp max(severity_level) as severity_level, max(_time) as lastTime by alert_id, headline, alert_title, alert_url, matched_company, event_id, severity_name, topic_list, search_list, entity_vulnerability, entity_threatActor, entity_malware, entity_ipAddress, entity_url, entity_asOrg, entity_hashValue, matched_searches, alert_time_text, source_name, source_url, source_channel_list, source_text, location_name, location_coords, location_radius, location_place_list
| alter ctti_severity = if(severity_level >= 4, "critical", "high")
```

### Vulnerability Matching Asset Inventory

Raises an issue when a CVE named in a Dataminr CTTI alert at High or above is present on one of your endpoints, using the XSIAM vulnerability assessment dataset va_endpoints. Needs vulnerability assessment data on the tenant.

| Setting | Value |
| --- | --- |
| Rule name | `Dataminr CTTI - Vulnerability Matching Asset Inventory` |
| Schedule (cron) | `0 * * * *` (Hourly, at the start of the hour) |
| Alert description | `$headline`<br>`$cve is present on endpoint $endpoint_name (va_endpoints). Topics: $topic_list. Saved searches: $search_list.` |
| Extra issue fields | `agent_hostname` = `endpoint_name` |

Drill-down query:

```
dataset = dataminr_ctti_raw | filter alert_id = "$alert_id" | dedup alert_id by desc updated_at | alter cve = json_extract_scalar_array(entity_vulnerability, "$") | arrayexpand cve | join type = inner (dataset = va_endpoints | arrayexpand cves | fields endpoint_name, cves) as ep ep.cves = cve | fields cve, endpoint_name, severity_name, headline, alert_url
```

XQL query:

```
dataset = dataminr_ctti_raw
| dedup alert_id by desc updated_at
| filter severity_level >= 3 and entity_vulnerability != null
| alter cve = json_extract_scalar_array(entity_vulnerability, "$")
| arrayexpand cve
| join type = inner (dataset = va_endpoints | arrayexpand cves | fields endpoint_name, cves) as ep ep.cves = cve
| alter topic_list = arraystring(json_extract_scalar_array(topics, "$"), ", "), search_list = arraystring(json_extract_scalar_array(matched_searches, "$"), ", ")
| alter topic_list = if(topic_list = null or topic_list = "", "none", topic_list), search_list = if(search_list = null or search_list = "", "none", search_list)
| alter source_channel_list = arraystring(json_extract_scalar_array(source_channels, "$"), ", "), location_place_list = arraystring(json_extract_scalar_array(location_places, "$"), ", "), alert_time_text = format_timestamp("%Y-%m-%dT%H:%M:%SZ", alert_timestamp), location_coords = if(latitude != null and longitude != null, concat(to_string(latitude), ", ", to_string(longitude)), null), alert_title = if(has_intel_agents = true, concat("✨ ", headline), headline)
| comp max(severity_level) as severity_level, max(_time) as lastTime by alert_id, headline, alert_title, alert_url, cve, endpoint_name, event_id, severity_name, topic_list, search_list, entity_vulnerability, entity_threatActor, entity_malware, entity_ipAddress, entity_url, entity_asOrg, entity_hashValue, matched_searches, alert_time_text, source_name, source_url, source_channel_list, source_text, location_name, location_coords, location_radius, location_place_list
| alter ctti_severity = if(severity_level >= 4, "critical", "high")
```

### Indicator Observed In Telemetry

Raises an issue (High, or Critical for a Critical alert) when an IP address from a Dataminr CTTI alert at High or above appears in your endpoint network telemetry (xdr_data). Needs Cortex agents or other data in xdr_data.

| Setting | Value |
| --- | --- |
| Rule name | `Dataminr CTTI - Indicator Observed In Telemetry` |
| Schedule (cron) | `0 * * * *` (Hourly, at the start of the hour) |
| Alert description | `$headline`<br>`IP $ip was seen in network traffic from endpoint $agent_hostname (xdr_data). Topics: $topic_list. Saved searches: $search_list.` |
| Extra issue fields | `agent_hostname` = `agent_hostname`, `action_remote_ip` = `ip` |

Drill-down query:

```
dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip = "$ip" | fields _time, agent_hostname, action_local_ip, action_remote_ip, action_remote_port, actor_process_image_name | sort desc _time
```

XQL query:

```
dataset = dataminr_ctti_raw
| dedup alert_id by desc updated_at
| filter severity_level >= 3 and entity_ipAddress != null
| alter ip = json_extract_scalar_array(entity_ipAddress, "$")
| arrayexpand ip
| join type = inner (dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null | fields agent_hostname, action_remote_ip) as net net.action_remote_ip = ip
| alter topic_list = arraystring(json_extract_scalar_array(topics, "$"), ", "), search_list = arraystring(json_extract_scalar_array(matched_searches, "$"), ", ")
| alter topic_list = if(topic_list = null or topic_list = "", "none", topic_list), search_list = if(search_list = null or search_list = "", "none", search_list)
| alter source_channel_list = arraystring(json_extract_scalar_array(source_channels, "$"), ", "), location_place_list = arraystring(json_extract_scalar_array(location_places, "$"), ", "), alert_time_text = format_timestamp("%Y-%m-%dT%H:%M:%SZ", alert_timestamp), location_coords = if(latitude != null and longitude != null, concat(to_string(latitude), ", ", to_string(longitude)), null), alert_title = if(has_intel_agents = true, concat("✨ ", headline), headline)
| comp max(severity_level) as severity_level, max(_time) as lastTime by alert_id, headline, alert_title, alert_url, ip, agent_hostname, event_id, severity_name, topic_list, search_list, entity_vulnerability, entity_threatActor, entity_malware, entity_ipAddress, entity_url, entity_asOrg, entity_hashValue, matched_searches, alert_time_text, source_name, source_url, source_channel_list, source_text, location_name, location_coords, location_radius, location_place_list
| alter ctti_severity = if(severity_level >= 4, "critical", "high")
```

**Drill-down queries:** each one opens the rows behind that one issue, not the whole dataset. Monitored Organisation shows every copy of the alert (new and updated), Vulnerability shows which CVEs matched which endpoints, and Indicator Observed In Telemetry shows the network events that touched the IP.

**Alert updates:** an `alert.updated` row lands in the dataset only. It does not update the existing issue, because correlation rules cannot update issues. Suppression lasts 24 hours, so an update that arrives more than 24 hours after the first issue can raise a second issue for the same alert. To prevent that, add `| filter source_log_type = "dataminr_ctti_alert"` after the `dedup` stage (the issue then never reflects later updates).

### If you change a rule

- **Keep the field mapping.** The enrichment reads the issue fields in the mapping table above. If the final stage of your query drops a column (for example `entity_vulnerability` after a `comp` that groups only by `alert_id`), or the field is not mapped, the enrich script receives `null` for it: no Cyber Context tables, no live brief, no linked indicators. Every `comp` must keep the mapped columns in its `by` list.
- **List columns are JSON text.** `entity_*`, `topics`, `matched_companies` and `matched_searches` are JSON strings in the dataset. Read them with `json_extract_scalar_array` before `arrayexpand`, and map the original column, not the expanded one.
- **Match the schedule to the time frame.** A rule that runs once a day must look back 24 hours. A shorter time frame skips every alert outside it.
- **Suppression decides how many issues an alert makes.** Suppressing on `alert_id` gives one issue per alert. Adding another field (such as `matched_company`) gives one issue per alert and value.

## Dataset fields

The dataset columns are `alert_id`, `alert_timestamp`, `event_id`, `event_kind`, `parent_alert_id`, `schema_version`, `source_log_type`, `updated_at`, `headline`, `sub_headline_title`, `sub_headline`, `severity_level`, `severity_label`, `severity_name`, `source_name`, `source_url`, `source_href`, `source_channels`, `source_text`, `latitude`, `longitude`, `location_name`, `location_radius`, `location_places`, `location_place_levels`, `location_state`, `location_country`, `topics`, `matched_companies`, `matched_searches`, `matched_search_ids`, one column per entity type (`entity_ipAddress`, `entity_url`, `entity_vulnerability`, `entity_malware`, `entity_threatActor`, `entity_asOrg`, `entity_hashValue`), `entity_cvss_scores`, `max_cvss_score`, `alert_url`, `rti_link`, `has_intel_agents`, and, with **Include Event Context** on, `live_brief`, `intel_agents` and `predictive_intel`. `has_intel_agents` and `updated_at` are written on every row, and `intel_updated_at` on every row that has intelligence, even with **Include Event Context** off.

`source_log_type` is `dataminr_ctti_alert` for new alerts and `dataminr_ctti_alert_updated` for updates. List fields are stored as JSON text; read them with `json_extract_scalar_array`.

The dataset can hold more than one row per `alert_id`: a backfill and the stream can overlap, an alert update is a new row, and a failed fetch cycle replays. The correlation rules and the example queries keep the latest row per `alert_id` (`dedup alert_id by desc updated_at`).

## Indicator types

All seven CTTI entity types map to standard indicator types from the **Common Types** pack. This pack defines **no custom indicator type**.

| CTTI entity | Indicator type |
| --- | --- |
| ipAddress | IP / IPv6 / CIDR / IPv6CIDR |
| url | Domain, or URL when the value has a scheme or path |
| vulnerability | CVE |
| malware | Malware |
| threatActor | Threat Actor |
| asOrg | ASN |
| hashValue | File (MD5, SHA1, SHA256 only) |

Malware and threat actor indicators use the display name (for example `APT28` or `BlackCat`) as the value. The CTTI entity id is kept in `rawJSON.dataminr_ctti_entity_id`.

New indicators default to TLP **Amber**, the tag `Dataminr CTTI`, and reputation **Suspicious** (CVEs with a CVSS score are scored from it instead: 4.0 and above is Bad, above 0 is Suspicious). All three can be changed on the Event Collector instance.

**Where to find them:** Threat Management > Threat Intelligence > **Indicators (TIM)**, source `API`. The **Indicators** page next to it lists only IPs, domains, URLs and file hashes, so CVE, malware, threat actor and ASN indicators from CTTI do not appear there.

## Volume and cost

`dataminr_ctti_raw` counts against your XSIAM ingest licence. The levers, all on the Event Collector instance:

- **Saved Searches** decide which alerts you get. If left empty, the stream returns every stream-enabled saved search, and the first-fetch backfill runs over all of the key's saved searches. Backfilled rows carry the saved search they came from in `matched_searches` and `matched_search_ids`. The backfill stops where the stream starts, but an alert that matches several saved searches is written once per search during the backfill; the correlation rules keep one issue per alert.
- **Entity Types** trims entity detail from each alert. It reduces bytes, not the number of alerts.
- **Include Event Context** (off by default) adds the large real-time intelligence block; leave it off to save ingest.
- Turning off **Include Alert Updates** (on by default) drops `alert.updated` rows.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Every request returns 404 | The Server URL does not end in `/api`. |
| The instance health shows a 401 | The API key expired or was revoked. Enter a new key; fetching resumes with no gap. |
| A saved search brings no alerts | **Public API alerts stream** is off for it in CTTI. |
| Alerts in the dataset but no issues | No correlation rule is imported, or it is still disabled. See [Import the correlation rules](#import-the-correlation-rules). |
| Issue has no CTTI context; Alert Info shows no Dataminr CTTI Alert ID | The rule's issue field mapping was changed or lost. Re-import the rule from `!DataminrCTTICorrelationRules`, or see [If you change a rule](#if-you-change-a-rule). |
| No playbook ran on the issue | The playbook is not adopted, or its automation rule is missing or disabled. See [Adopt the playbook and turn on its trigger](#adopt-the-playbook-and-turn-on-its-trigger). |
| CVE, malware or threat actor indicators seem missing | They are on **Indicators (TIM)**, not on the **Indicators** page. |
| The issue has extra indicators with verdict Unknown (the alert's own link, links from the source text) | XSIAM extracted them from the mapped issue fields when the issue was created; they are not CTTI entities. For the alert's own link, see [Keep the alert link out of the issue's indicators](#keep-the-alert-link-out-of-the-issues-indicators-optional); for the rest, see [How issues are enriched](#how-issues-are-enriched). |

## Support

- If you have questions or concerns about the content you're receiving, please reach out for support at [https://www.dataminr.com/dataminr-support#support](https://www.dataminr.com/dataminr-support#support), OR email your Dataminr Customer Success Manager.
