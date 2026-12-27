# Group-IB Attack Surface Management

Ingests Group-IB ASM issues, assets and leaks into Cortex as incidents and adds commands to triage
issues, manage asset scope, monitor leaks, administer companies, and read dashboard scores and
reports.

Built on the `ciaops` library 3.2.1, which the integration's `demisto/vendors-sdk` image bundles.

## In this document

| Section | What it covers |
| --- | --- |
| Authentication | The account and the API key the instance needs |
| Configure Group-IB Attack Surface Management in Cortex | Every setting, the company scope, the portal links, a goal-to-setting guide and what the connection test checks |
| fetch-incidents | How the fetch reads the feeds: its state, deduplication, incident delivery, the filters on values that change, failures and the debug log |
| Commands | The commands at a glance and how to page a list command |
| Indicators | The CVE and look-alike domain indicators the pack creates |
| Identifiers | The organization's own addresses, domains and certificates, which stay out of the indicators |
| Incident layouts | The tabs and sections, the standard Cortex fields, incident names, details and labels |
| Registrant data, Account contacts | What reads `[masked]`, and where |
| Pre-Processing Rule | How a record fetched again updates or closes its incident, and what opens one |
| Known limitations | What the platform and the ASM API do not allow |
| Command reference | The arguments and the context output of every command |

## Authentication

HTTP Basic: the portal login as the username, an API key generated in the ASM portal under **Help >
API** as the password. Only an Admin account can use the API. See the instance description for the
full setup walkthrough.

## Configure Group-IB Attack Surface Management in Cortex

| Parameter | Section | Advanced | Default | Description |
| --- | --- | --- | --- | --- |
| **GIB ASM URL** | Connect |  | `https://asm.group-ib.com` | The host of the ASM API, starting with `https://`. The API's base URL, which ends in `/api/v1`, works as well. |
| **Username** | Connect |  |  | The ASM portal login and the API key generated in the portal under Help > API. Only an Admin account can use the API. |
| **ASM portal URL (for incident links)** | Connect | Advanced |  | The base URL of the **GIB ASM Portal Link** on an incident. Defaults to the API URL. Set this when the ASM portal is served from a different host. An `/api` or `/api/v1` path at the end is dropped, as it is from **GIB ASM URL**. |
| **Portal link template** | Connect | Advanced | `{base}/{section}?companyId={company_id}&{id_param}={id}` | The template for the incident portal link. Placeholders: `{base}` - the portal URL, `{section}` - `issues` (issues and leaks) or `assets`, `{company_id}` - the record's company ID, `{id_param}` - `issueId` or `assetId`, `{id}` - the record ID. The default opens the record the way the ASM portal links to it. Leave empty to omit the link. |
| **Fetch incidents** | Collect |  |  |  |
| **Incident type** | Connect |  |  |  |
| **Incidents Fetch Interval** | Collect |  | `1` |  |
| **Trust any certificate (not secure)** | Connect | Advanced |  |  |
| **Use system proxy settings** | Connect | Advanced |  |  |
| **Dashboard and report timeout (seconds)** | Connect | Advanced | `270` | The time a dashboard-scores or report request waits for ASM to answer, 1 to 1800 seconds. ASM computes dashboard scores when they are requested, and either request can take several minutes on a loaded platform; a request that runs out of time fails. Neither such a request nor one ASM answers with a server error is sent again, so ask again after a pause, as the refresh job does on its next run; a request refused for the rate limit is sent again. Cortex stops a command at its own timeout, so a longer wait needs a longer `execution-timeout` on the command as well. The `timeout` argument of the dashboard and report commands sets the wait for one call. |
| **Company IDs** | Collect |  |  | A comma-separated list of the Group-IB ASM company identifiers to ingest. One instance can serve several companies; each keeps its own fetch state and deduplication cache. Required when **Fetch incidents** is enabled, unless **Fetch every available company** is on. Use `!gibasm-list-companies` to discover IDs. |
| **Fetch every available company** | Collect |  | `false` | Whether to ingest every active company the API key can reach while **Company IDs** is empty; newly onboarded companies are then picked up automatically. The company list is re-resolved hourly. Intended for MSSP and partner accounts. |
| **Incidents first fetch** | Collect |  | `3 days` | The period the first read of each collection reaches back, and the start of the window every full re-walk reads. Accepts relative formats (for example `3 days`, `30 minutes ago`) or absolute dates (`2024-01-01`); a moment in the future is refused. The window filters on a record's last-seen time (for an asset, the later of its last-seen and last-scan times), so issues that ASM re-detects daily fall inside any window, while leaked-credential issues keep the time they were found. A long first window is read over several fetch iterations. The start is fixed at the first fetch of each company and collection and kept until a record is read, so a window as short as `now` still reads every record stamped after it; until then, a change that reaches further back takes effect, and after that, a change takes effect only after the instance's fetch state is reset. |
| **Number of API requests per fetch** | Collect |  | `1` | The number of API pages read per company and collection in one fetch iteration; each page holds up to **API page size (count)** records. It counts API requests, not incidents, which **Maximum incidents per fetch** caps. A read that needs more pages continues at the next iteration from where it stopped. While such a read is pending, an iteration first reads the newest page of the feed (**Read the head of the feed**), so that new records, up to one page of them, do not wait for the read to finish. That page takes one of the requests and is read only while deduplication is on (see **Skip updated incidents (prevent duplicates)**). With `1`, iterations alternate between the pending read and the newest page, so the read takes about twice as many iterations. |
| **API page size (count)** | Collect |  | `100` | The number of records requested in a single collection call, 1 or greater. Lower this if responses time out. |
| **API page size ceiling** | Collect | Advanced | `5000` | The upper bound for **API page size (count)**, which is refused above it, and for the `count` argument of the list and search commands, which is reduced to it. Cannot exceed 5000, the API's maximum; a larger value is reduced to 5000. |
| **Delay between API requests (seconds)** | Collect | Advanced | `1.1` | The pause between any two API requests of a fetch or of a command. Group-IB ASM allows one request per second and returns HTTP 429 above that rate; keep at least 1.05 unless Group-IB confirms a higher rate for the account. Accepts fractions, for example 1.5; 0 to 60 seconds. |
| **Maximum incidents per fetch** | Collect |  | `200` | The upper bound on the incidents emitted in one fetch iteration, shared across every selected company and collection. Caps a burst after downtime. The cap is checked between API pages, so a fetch may overshoot it by up to one page. Set to `0` to disable the cap; a negative value is refused. |
| **Collections to fetch** | Collect |  | `issues/updated` | The Group-IB ASM collections to ingest as Cortex incidents in the same fetch iteration. Each collection keeps its own fetch state and deduplication cache per company in `lastRun`. `leaks/updated` returns the same records `issues/updated` returns for the Leaked Credentials category, so select both only with an issue category filter that leaves Leaked Credentials out. |
| **Create indicators** | Collect |  | `CVE,Look-alike domain` | The indicator types created from fetched incidents and linked to them. `CVE` creates a CVE indicator, without a verdict, for each CVE ID of a vulnerability issue or of a software asset, for vulnerability management. `Look-alike domain` creates a Domain indicator for a registered domain that resembles the company's own, with the verdict **Look-alike domain verdict** names (none by default), for monitoring and correlation rather than blocking; these assets are fetched only when `typosq` is in **Filter by Asset Type**. No other value a record names becomes an indicator unless **Relate indicators to affected assets** is enabled. Select `None` alone to create no indicators. Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Look-alike domain verdict** | Collect | Advanced | `None` | The verdict GIBASMCreateIndicators gives the Domain indicator of a look-alike domain (see **Create indicators**). `None` creates it without a verdict, for someone to decide on. `Suspicious` or `Malicious` marks every look-alike domain the integration fetches, and so feeds whatever acts on verdicts, a block list among them, although a look-alike domain is a registration that resembles the company's domain rather than a proven threat. A CVE indicator never takes a verdict. A change applies to the incidents created after it. |
| **Look-alike domain severity** | Collect | Advanced | `As other assets` | The severity of a look-alike domain incident (asset type `typosq`). `As other assets` gives a look-alike domain the severity every asset gets from **Asset incident severity** and **Severity mapping override**, which is Informational for one without findings unless those settings change it. `Informational`, `Low`, `Medium`, `High` or `Critical` gives every look-alike domain that level instead, whatever those two settings say; the other assets keep theirs. `Active: Low`, `Active: Medium`, `Active: High` or `Active: Critical` gives that level to an active look-alike domain, one that ASM attributes a threat to, that has a mail exchanger, or that answers HTTP with a 2xx or 3xx status, and leaves the others at `As other assets` or at the level selected beside it. Select at most one level for every look-alike domain and one for an active one, for example `Informational` and `Active: High`. Where **Incident delivery** updates incidents, a look-alike domain that starts or stops being active arrives again with its new severity, and a change of this setting reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Relate indicators to affected assets** | Collect | Advanced | `false` | Whether GIBASMCreateIndicators relates each CVE indicator to the host it was found on (`related-to`), and each look-alike domain to the company domain it resembles (`impersonates`). Creating a relationship creates its other side as an indicator, without a verdict, when none exists, so the organization's own hosts and domains become indicators in Cortex, which an enrichment integration may then look up. A change applies to the incidents created after it. |
| **Filter by Issue Status** | Collect |  |  | The server-side filter passed to `/issues/updated` as `status[]`. Leave empty to fetch every status. Values mirror the API contract, including the spaces in `under review` and `false positive`. The statuses selected in **Close the incident when the issue is** are requested as well, so that an issue leaving the filtered statuses still closes its incident; a record in such a status opens none. |
| **Filter by Issue Severity** | Collect |  |  | The server-side filter passed to `/issues/updated` as `severity[]`. The API enum uses `crit`, not `critical`. Leave empty to fetch every severity. ASM lowers a vulnerability issue's severity a few days after it finds it, and a person can set it by hand, so on Cortex XSOAR, where **Incident delivery** updates incidents and deduplication is on, as by default, a full re-walk asks without this filter and applies it to each issue itself; an issue fetched before that no longer matches still updates or closes its incident and opens none, and a new issue outside the filter is skipped (see *Filters on values that change* in the integration README). |
| **Filter by Issue Category** | Collect |  |  | A comma-separated list of ASM issue categories (server-side filter on `category[]`): SSL/TLS Security, Vulnerabilities, Leaked Credentials, Network Security, DNS & Domains, Darkweb mentions, Malware Security, Email Security. Leave empty to fetch every category. |
| **Filter by Issue Free Text** | Collect | Advanced |  | The server-side filter passed to `/issues/updated` as `filterString`: a case-insensitive substring match on the issue's asset, reason and type, not on its additional info. A value also matches inside longer values: `203.0.113.1` matches `203.0.113.10` as well. |
| **Filter by Issue Test Name** | Collect | Advanced |  | A comma-separated list of ASM check names (server-side filter on `testName[]`). Use to ingest only the checks your SOC acts on. |
| **Filter by Leak Status** | Collect | Advanced |  | The server-side filter on `/leaks/updated` `status[]`. Used only when `leaks/updated` is in **Collections to fetch**. The statuses selected in **Close the incident when the issue is** are requested as well. |
| **Filter by Asset Type** | Collect | Advanced |  | The server-side filter on `/assets/updated` `type[]`. Used only when `assets/updated` is in **Collections to fetch**. Leave empty for the six inventory types. `typosq` selects the look-alike domains ASM finds, registered domains that resemble the company's own, which can outnumber the inventory and are re-observed every day; to fetch them beside the inventory, select all seven types. |
| **Filter by Asset Discovery Source (issues)** | Collect | Advanced |  | The server-side filter on `/issues/updated` `assetDiscovered[]`, the discovery source of the asset an issue sits on. A company list that adds the asset can relabel it, so on Cortex XSOAR, where **Incident delivery** updates incidents and deduplication is on, as by default, a full re-walk asks without this filter and applies it to each issue itself; an issue fetched before that no longer matches still updates or closes its incident and opens none, and a new issue outside the filter is skipped (see *Filters on values that change* in the integration README). |
| **Filter by Asset Status (issues)** | Collect | Advanced |  | The server-side filter on `/issues/updated` `assetStatus[]`, the confirmation status of the asset an issue sits on. Used only when `issues/updated` is in **Collections to fetch**. An asset is confirmed or excluded after its issues are found, so on Cortex XSOAR, where **Incident delivery** updates incidents and deduplication is on, as by default, a full re-walk asks without this filter and applies it to each issue itself; an issue fetched before that no longer matches still updates or closes its incident and opens none, and a new issue outside the filter is skipped (see *Filters on values that change* in the integration README). |
| **Filter by Asset Status (assets)** | Collect | Advanced |  | The server-side filter on `/assets/updated` `status[]`. Used only when `assets/updated` is in **Collections to fetch**; the statuses selected in **Close the incident when the asset is** are requested as well. |
| **Filter by Asset Discovery Source (assets)** | Collect | Advanced |  | The server-side filter on `/assets/updated` `discover[]`, the source that discovered the asset. Used only when `assets/updated` is in **Collections to fetch**; the issue feed is filtered by **Filter by Asset Discovery Source (issues)**. A company list that adds an asset can relabel it, so on Cortex XSOAR, where **Incident delivery** updates incidents and deduplication is on, as by default, a full re-walk asks without this filter and applies it to each asset itself; an asset fetched before that no longer matches still updates or closes its incident and opens none, and a new asset outside the filter is skipped (see *Filters on values that change* in the integration README). |
| **Filter by Asset Health** | Collect | Advanced |  | The server-side filter on `/assets/updated` `hasIssues[]`, the worst open finding on the asset; `clean` selects assets without findings. Used only when `assets/updated` is in **Collections to fetch**. A finding solved or raised changes it, so on Cortex XSOAR, where **Incident delivery** updates incidents and deduplication is on, as by default, a full re-walk asks without this filter and applies it to each asset itself; an asset fetched before that no longer matches still updates or closes its incident and opens none, and a new asset outside the filter is skipped (see *Filters on values that change* in the integration README). |
| **Only manual-review issues** | Collect | Advanced | `false` | Whether to request only issues that require manual review (`manualReview=true`); every fetched issue then carries **GIB ASM Manual Review** as true. The switch stays on every request, the full re-walk included, since the record does not say whether the flag is set; an issue whose flag ASM clears is not read again and keeps its incident in its last state (see *Filters on values that change* in the integration README). Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Only active-scan issues** | Collect | Advanced | `false` | Whether to fetch only issues found by an active scan (`activeScan=true`); every fetched issue then carries **GIB ASM Active Scan** as true. The switch stays on every request, the full re-walk included, since the record does not say whether the flag is set; an issue whose flag ASM clears is not read again and keeps its incident in its last state (see *Filters on values that change* in the integration README). Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Only manual-severity issues** | Collect | Advanced | `false` | Whether to fetch only issues whose severity has been overridden by an analyst (`manualSeverity=true`); every fetched issue then carries **GIB ASM Manual Severity** as true. The switch stays on every request, the full re-walk included, since the record does not say whether the flag is set; an issue whose flag ASM clears is not read again and keeps its incident in its last state (see *Filters on values that change* in the integration README). Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Only cloud issues** | Collect | Advanced | `false` | Whether to fetch only issues attached to cloud assets (`cloudIssue=true`); every fetched issue then carries **GIB ASM Cloud Issue** as true. The switch stays on every request, the full re-walk included, so an issue whose asset ASM no longer counts as a cloud asset is not read again and keeps its incident in its last state (see *Filters on values that change* in the integration README). Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Only exceeded-asset issues** | Collect | Advanced | `false` | Whether to fetch only issues on assets beyond the licensed surface limit (`exceededAsset=true`). The switch stays on every request, the full re-walk included, since the record does not say whether its asset exceeds the limit; an issue whose asset is back within it is not read again and keeps its incident in its last state (see *Filters on values that change* in the integration README). |
| **Severity mapping override** | Optimize | Advanced |  | A comma-separated list of `label=severity` pairs that override how an ASM severity becomes a Cortex incident severity, for example `medium=low, critical=high`. The label is the severity as the record carries it: `critical`, `high`, `medium`, `low`; `crit`, the spelling of the issue filter, names `critical` as well. The severity may be a name (unknown, informational or info, low, medium, high, critical) or one of the Cortex severity numbers 0, 0.5, 1, 2, 3, 4; a value between them, such as 1.5, is refused. Unlisted labels keep the defaults: critical=Critical, high=High, medium=Medium, low=Low. An asset incident set to `by findings` takes the same labels from the worst open finding on the asset, `clean` when it has none (Informational by default), or `has issues` when its finding names no level (Low by default); both can be re-mapped the same way, for example `clean=low`. A label no record carries is refused. Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Asset incident severity** | Optimize | Advanced | `by findings` | The severity of an asset incident. ASM assets have no severity of their own; `by findings` gives an asset the severity of its worst open finding, clean inventory Informational and an asset whose finding names no level Low, all as **Severity mapping override** maps them. Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Issue incident name template** | Optimize | Advanced |  | The template that overrides the incident name for issues. Any key of the issue's `GIBASM.Issue` context (see `gibasm-list-issues`) except `title` and `summary` can be used, for example `{severity_label} \| {category} \| {asset} ({company_name})` or `{type} - {asset}:{port_text}`. Leave empty for the default `{headline} - {asset} [{short_id}]`, which reads `Server uses old protocol: TLS1.1 on port 8443 - 198.51.100.3 [1f2e3d4c]`, `Server supports weak ciphers on port 2053 - 198.51.100.22 [5a6b7c8d]` and `CVE vulnerability - CVE-2099-1101 on port 80 - 203.0.113.20 [a1b2c3d4]`: `headline` is the type with the CVEs of a vulnerability issue (`cve_label`, up to three IDs in sorted order and a count of the rest, `CVE-2099-1001, CVE-2099-1002, CVE-2099-1003 +17`) and its port when the record names one (`on ports 80, 443` on two ports), otherwise the first sentence of the reason ASM gives (of its long description when it gives no reason), cut at 90 characters, or the type alone without either. The built-in names end with the first eight characters of the record ID, `short_id`; the full ID is in **GIB ASM ID** and **External System ID**. An empty field drops the separator next to it (spaces around at most one of `- : \| / , ;`), so `{type} - {asset}:{port_text}` renders `Open port - 203.0.113.10` on an issue without a port, while `{type} ({score}) - {asset}` keeps its parentheses on an issue without a score. A template that names a field no issue carries, or that cannot be rendered, is refused by the connection test in the terms of this setting, for example `{asset.name} is not a placeholder`. |
| **Asset incident name template** | Optimize | Advanced |  | The template that overrides the incident name for assets, for example `{company_name}: new {type} {asset}`. Leave empty for the default `{asset_category}: {asset_label} - {vulnerable_product} - {typosquat_root_domain} [{short_id}]`, which reads `Domain asset: www.example.com [1a2b3c4d]`, `Software asset: 198.51.100.12 - nginx [5e6f7a8b]`, `SSL certificate asset: www.example.com - CERTIFICATE_HASH [9c0d1e2f]` and `Look-alike domain: examp1e.example - example.com [2f3e4d5c]`; `asset_label` is the asset value, with the common name of a certificate before it. The built-in names end with the first eight characters of the record ID, `short_id`; the full ID is in **GIB ASM ID** and **External System ID**. An empty field drops the separator next to it; a template that names a field no asset carries, or that cannot be rendered, is refused by the connection test in the terms of this setting, for example `{asset.name} is not a placeholder`. |
| **Leak incident name template** | Optimize | Advanced |  | The template that overrides the incident name for leaks, for example `{count} credentials leaked - {asset}`. Leave empty for the default `Leaked credentials: {leak_type} - {asset} - {count_text} - {leak_date} [{short_id}]`, which reads `Leaked credentials: Combolist - example.com - 12 accounts - 2026-07-17 [7b8c9d0e]`; `leak_type` lists the source types in sorted order, `count_text` counts the credential rows (`1 account`, `12 accounts`) and `leak_date` is the UTC day of the leak, from the first scanner observation or, without one, the first-seen date of the record. The built-in names end with the first eight characters of the record ID, `short_id`; the full ID is in **GIB ASM ID** and **External System ID**. An empty field drops the separator next to it; a template that names a field no leak carries, or that cannot be rendered, is refused by the connection test in the terms of this setting, for example `{asset.name} is not a placeholder`. |
| **Leaked credential rows** | Optimize | Advanced | `signature` | The part of a leak's credential rows that is copied into Cortex - the incident, its raw evidence, and the output and raw response of every command that returns an issue or leak record. `signature` keeps the login as ASM serves it and writes each password as its length and the number of its masked characters, for example `<pwd:len=8,stars=6>`. `full` copies the password as ASM serves it; ASM masks passwords at the source, but its mask leaves some characters visible on part of the records. `redacted` drops the login and the password and keeps the domain, leak name and date; the login is personal data some organizations may not replicate into Cortex. `omit` keeps only the count. From the most to the least disclosed, the modes are `full`, `signature`, `redacted` and `omit`; `gibasm-list-leaks` can withhold more of the rows for one call, never less. Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Maximum credential rows per record** | Optimize | Advanced | `1000` | The number of credential rows of one leak or leaked-credential issue that are copied into Cortex - the first rows, in the order ASM serves them, in the incident's **GIB ASM Leak Records** grid and **GIB ASM Evidence** field, in the output and raw response of `gibasm-list-leaks`, `gibasm-list-issues` and `gibasm-get-issue`, and in the raw response of `gibasm-extract-issue-iocs`. A lower value makes the incidents smaller and shows fewer rows in Cortex; a higher value shows more rows and makes them larger, and `0` copies every row. The rows copied follow **Leaked credential rows**, which under `omit` copies none. The count (**GIB ASM Leak Count**) and the accounts and domains the rows name (**GIB ASM Leak Accounts**, **GIB ASM Leak Domains**) cover every row, so the `Group-IB ASM - Leaked Credentials Response` playbook still names every account; an incident whose rows were cut says how many in its details, and the commands say so in the War Room. `gibasm-get-issue-evidence` and `gibasm-get-issue-evidence-bulk` are not cut by this setting; their `limit` argument bounds the rows in the context and the War Room, and their raw response keeps every row the API served, as **Leaked credential rows** discloses it. A whole number, 0 or greater. Where **Incident delivery** updates incidents, a change reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Mask registrant data** | Optimize | Advanced | `Look-alike domains` | The registrant data that reads `[masked]` wherever the integration writes it - incident fields, context, the raw evidence field and the raw responses of the commands. `Look-alike domains` masks the registrant of a look-alike domain (**GIB ASM Typosquat Owner**), which can name a person, a privacy service or a domain seller. `Own domains` masks the registrant name and email of the organization's own domains (**GIB ASM Owner**, **Registration Email**), which the ownership decision on a new asset can rest on; the registrar stays shown. `Issue evidence` masks the WHOIS data in the evidence rows of DNS & Domains issues that `gibasm-get-issue-evidence` and `gibasm-get-issue-evidence-bulk` return. An empty value, or the dash ASM writes for one, is never masked; the raw response keeps the dash and the incident field reads empty. A kind left out of the selection is copied as ASM serves it; select `None` alone to mask nothing. Where **Incident delivery** updates incidents, a change to `Look-alike domains` or `Own domains` reaches the existing incidents by the next full re-walk at the latest (see *Changing a setting* in the integration README). |
| **Mask account contacts** | Optimize | Advanced | `true` | Whether to mask the account manager's email (`managerEmail`) that `gibasm-list-partners`, `gibasm-list-clients` and `gibasm-get-client` return, and the API user's login (`userId`) and the address of each portal sign-in (`x_real_ip`) that `gibasm-get-user-logs` returns: they then read `[masked]` in the context, the War Room and the raw response. A value that says there is none, such as an empty one, is kept. Disable it to copy the account contacts and the sign-in addresses into Cortex as ASM serves them. |
| **Include raw evidence in incidents** | Optimize | Advanced | `true` | Whether to copy the Group-IB record into the **GIB ASM Evidence** field as JSON, with the credential rows **Maximum credential rows per record** copies as **Leaked credential rows** discloses them, its registrant data as **Mask registrant data** masks it, and any text longer than 65,536 characters cut. Disable it to keep incidents small, or where the raw payload must not be stored in incidents - the structured fields stay populated either way. |
| **Incident delivery** | Optimize | Advanced | `Automatic` | The way a record the fetch reads again reaches Cortex. `Automatic` follows the platform - incidents are updated on Cortex XSOAR, where the pre-processing rule installs, and each record raises one alert on Cortex XSIAM and Cortex Platform, where it does not. `Update incidents` emits a record again whenever what it carries changes, for the pre-processing rule to update or close its incident or drop it; on Cortex XSIAM or Cortex Platform, where the rule does not install, each change opens a new alert. `One alert per record` emits a record only while the deduplication cache does not hold it, and keeps the cache whatever **Skip updated incidents (prevent duplicates)** says. No incident is then updated or closed from ASM, and a record read in a status selected for closing raises no alert until it is active again. On Cortex XSOAR it suits an instance that runs without the pre-processing rule. With one alert per record, **Deduplication lookback (days)** must be 1 or greater. |
| **Skip updated incidents (prevent duplicates)** | Optimize | Advanced | `true` | Whether to suppress an ASM record while its content is unchanged since the last fetch. A record whose status, severity, explanation or asset attributes changed is re-ingested so the pre-processing rule can update the existing incident; one only seen again is not. The update writes the incident's name and severity as well, so a name or severity set by hand is replaced when the record next arrives changed. A record can be read more than once - inside **Window overlap (minutes)**, on the newest page read while a read is pending, and at every full re-walk - and with this disabled it reaches the pre-processing rule each time; an active record whose incident was closed by hand then opens a new incident at its next re-read, not only when its data changed, so close such a record through a status decision in ASM or keep this enabled. **Deduplication lookback (days)** sets how long the cache remembers a record. Turning this off discards the cache; turning it back on re-emits every record once. Where **Incident delivery** gives each record one alert, as it does on Cortex XSIAM and Cortex Platform by default, the cache is always used, whatever this setting says; a record raises an alert the first time it is fetched outside the closing statuses, and no other while the cache holds it. |
| **Deduplication lookback (days)** | Optimize | Advanced | `90` | The number of days a record stays in the deduplication cache after it was last read. A record still in the feed is refreshed on every read, so the value only has to outlast the longest gap between two reads of the same record. Where **Incident delivery** updates incidents, the value is used only when **Skip updated incidents (prevent duplicates)** is enabled. Set to `0` to disable built-in deduplication, which discards the cache; enabling it again re-emits every record once. With deduplication on and full re-walks enabled, the value has to cover the **Full re-walk interval (hours)** plus two days, rounded up to whole days (3 with the default 24 hours); the connection test and every fetch refuse less. Where **Incident delivery** gives each record one alert, as it does on Cortex XSIAM and Cortex Platform by default, the cache is always used and `0` is refused. |
| **Full re-walk interval (hours)** | Collect | Advanced | `24` | The number of hours from the end of one full re-walk of a collection to the start of the next, which reads it again from the start of the first-fetch window instead of from the newest record already read. Group-IB ASM does not move a record in the feed when its status changes, so only a full re-walk reads an issue that was solved, ignored or marked a false positive; with **Skip updated incidents (prevent duplicates)** enabled only the records that changed are re-ingested. A longer interval needs a longer **Deduplication lookback (days)** (see that setting). On Cortex XSOAR, where **Incident delivery** updates incidents and deduplication is on, a re-walk asks without the filters on values that change, such as **Filter by Issue Severity** and **Filter by Asset Health**, so with one of them set it reads more pages than the regular reads do (see *Filters on values that change* in the integration README). Set to `0` to disable. |
| **Window overlap (minutes)** | Optimize | Advanced | `0` | The start of the next read of a feed, in minutes back from the newest record already fetched, 0 to 1440. `0` starts it one second after that record. An ASM scan stamps every look-alike domain with the second it ran at, so starting after that second reads those domains once rather than at every fetch. A value above `0` reads that many minutes again at every fetch, and deduplication suppresses the records it reads twice; it also brings in a record that ASM placed in the feed late, at or before the newest time already read, which with `0` waits for the next full re-walk. The newest page read while a read is pending (**Read the head of the feed**) starts the same way. |
| **Read the head of the feed** | Optimize | Advanced | `true` | Whether each fetch first reads the newest page of a feed while a read of that feed that needs several fetches is pending, so that new records, up to one page of them, do not wait for the read to finish. That page takes one of the requests **Number of API requests per fetch** allows, and with `1` fetches alternate between the pending read and the newest page. Disable it to give every request to the pending read, which then needs about half as many fetches at `1`; records that appear meanwhile wait for it. The newest page is read only while deduplication is on. |
| **Close the incident when the issue is** | Optimize |  | `solved,false positive,ignored` | The ASM statuses that close the incident of an issue or a leak. When a record arrives in a selected status, the pre-processing rule updates its open incident and then closes it with the matching close reason (the table is in the Pre-Processing Rule section of the integration README). A record in a selected status that has no incident opens none. ASM does not re-emit a record when its status changes, so the incident closes at the next full re-walk; shorten **Full re-walk interval (hours)** to close sooner. Changing the selection reaches the records already in a status it adds or removes when the fetch next reads them, at the latest at the next full re-walk; a record whose incident is closed refreshes the newest closed incident and opens no new one. Where **Incident delivery** gives each record one alert, as it does on Cortex XSIAM and Cortex Platform by default, no alert is closed; a record in a selected status opens none, and one that becomes active again afterward raises a new alert. Select `None` alone to close nothing and to open an incident for a record in any status. |
| **Close the incident when the asset is** | Optimize |  | `confirmed,false` | The ASM statuses that close the incident of an asset, with the same rules as **Close the incident when the issue is** - a record in a selected status closes its open incident with the matching close reason and opens none; with both statuses selected, only assets that await a decision (`new`) open incidents. Changing the selection reaches the assets already in a status it adds or removes as it does for issues. Select `None` alone to close nothing and to open an incident for every asset. |
| **Write only changed fields to an existing incident** | Optimize | Advanced | `true` | Whether the pre-processing rule leaves an existing incident untouched when every Group-IB ASM field on it already matches the incoming record, and writes only the fields that differ otherwise. A field that comes back from the incident in another shape than it was written - a Cortex multi-select field the mapper fills with one value (External Category Name, External Severity, External Status, External System ID) returned as a list, a timestamp that lost its offset, a number stored as text or a multi-select reordered - does not count as a change. Disable it to rewrite every field on each arrival; the incident's `modified` time then changes on every arrival. |
| **Pre-processing rule script** | Optimize | Advanced | `Report` | The action the integration takes when the pack's pre-processing rule `GIB ASM Rule All Types` has no script, as an installation or an update of the pack can leave it. Without its script the rule drops nothing, so a record read again or fetched by a second instance opens another incident, and a record in a status selected for closing opens an active one. `Report` reads the rule and never changes it; it fails the test of an instance that fetches and says how to select the script by hand. `Fill in` selects `GIBASMIncidentUpdate` in the rule when you press **Test**, and fails that test if it cannot. With either, the test of an instance that fetches also fails when it cannot read the pre-processing rules, and names the HTTP status the server answered; press **Test** as a user who may read the **Pre-Process Rules** settings, check the rule by hand, or select `Off`. The test of an instance that does not fetch never fails over the rule; under `Fill in` it selects the script where it can. A fetch looks at the rule too, on every run. Under `Fill in` it tries to select the script, which the server may not let a fetch do; while the rule has no script, under `Report` or `Fill in`, the fetch stops with an error that says what to do, and no incident is fetched until you select the script by hand or press **Test** under `Fill in`. A fetch that cannot read the pre-processing rules goes on only when `gibasm-check-preprocessing-rule` has checked the rule under this version of the pack; otherwise it stops and asks you to run that command, so no instance fetches with a rule nobody could check. Under `Report` and `Fill in` the test also fails while `GIBASMIncidentUpdate` runs as Limited User, which does not read incidents that carry roles; the error says how to set its Run as. `Off` leaves the rule unchecked. A rule that is disabled or runs another script is left as it is. The rule is checked only with **Incident delivery** at `Automatic` or `Update incidents`; an instance that gives each record one alert skips the check. Cortex XSOAR only; the rule does not install on Cortex XSIAM and Cortex Platform, and nothing looks for it there. |

### Company scope

One instance can serve one company, several companies, or every company the account can reach:

- **One or several** - list the IDs in **Company IDs**, comma-separated or one per line; an ID
  listed twice is fetched once. Discover them with `!gibasm-list-companies`.
- **Every available company** - leave **Company IDs** empty and enable **Fetch every available
  company**. Active companies are read from the API and re-resolved hourly, so a newly onboarded
  company starts being ingested without an instance edit. Intended for MSSP and partner accounts.

Each company keeps its own fetch state and its own deduplication state.

A `403` from the API usually means a company ID the account cannot see, and the commands that send a
company ID say so in their error, apart from `gibasm-update-company`, which reports a refusal in the
API's own words (see Known limitations). The commands that name records by their own IDs and send no
company ID do not: `gibasm-get-issue-evidence`, `gibasm-get-issue-evidence-bulk`,
`gibasm-get-report-by-id`, `gibasm-change-issue-status` and `gibasm-change-asset-status`.

When the API answers `gibasm-get-issue-evidence` or `gibasm-get-report-by-id` with a `404`, the
error also says that ASM has no record with that ID. ASM answers a status change of an issue ID it
does not know with a `422`, and `gibasm-change-issue-status` reports that issue as refused for an
unknown ID.

### Portal links

The **GIB ASM Portal Link** field opens a record the way the ASM portal links to it: an issue or a
leak as `PORTAL/issues?companyId=COMPANY&issueId=ID`, and an asset on the assets page as
`PORTAL/assets?companyId=COMPANY&assetId=ID`. If your ASM portal addresses records differently, set
**Portal link template**, or clear it to omit the link.

### Fitting the pack to your environment

#### Companies and portal links

| Goal | Setting |
| --- | --- |
| One instance should serve several companies, or every company the key can reach | **Company IDs**; **Fetch every available company** |
| The ASM portal lives on another host, or addresses records differently | **ASM portal URL (for incident links)**, **Portal link template** (`{base}`, `{section}`, `{company_id}`, `{id_param}`, `{id}`) |

#### Severity and incident names

| Goal | Setting |
| --- | --- |
| ASM severities do not match the SOC's priority scale | **Severity mapping override**, for example `medium=low, critical=4` |
| Asset incidents without findings should rank above Informational | **Severity mapping override** with the `clean` label, for example `clean=low` |
| Asset incidents should not compete with issues in the incident list | **Asset incident severity** |
| Look-alike domains that answer HTTP with a 2xx or 3xx status, receive mail or carry a threat should rank above the parked ones | **Look-alike domain severity**, for example `Informational` and `Active: High` |
| Incident titles should follow a house convention | **Issue / Asset / Leak incident name template**, rendering any key of the record's `GIBASM` context except `title` and `summary` |

#### What is copied into Cortex

| Goal | Setting |
| --- | --- |
| Leaked passwords should be copied as ASM masks them, or leaked logins must not be replicated into Cortex | **Leaked credential rows** (`full`, `signature`, `redacted`, `omit`). It covers leak incidents, leaked-credential issues, the raw evidence field, and what the list and evidence commands write to the War Room and to context. |
| Incidents of mass leaks are too large, or should hold every credential row | **Maximum credential rows per record**, `1000` by default; `0` copies every row. The count, the accounts and the domains cover every row whatever it says |
| Registrant names and emails must not be replicated into Cortex, or the registrant of a look-alike domain should be shown | **Mask registrant data** (`Look-alike domains`, `Own domains`, `Issue evidence`); see Registrant data below |
| The account manager's email, the API user's login and the sign-in addresses should be shown | **Mask account contacts** off; see Account contacts below |
| The raw Group-IB payload must not be stored in incidents | **Include raw evidence in incidents** |

#### Requests and reads

| Goal | Setting |
| --- | --- |
| Group-IB confirmed a higher request rate for the account | **Delay between API requests (seconds)** |
| Pages of issues time out | **API page size (count)**; leaked-credential issues are the heaviest records |
| A long read of a feed should finish in fewer fetches | **Number of API requests per fetch** or **API page size (count)** higher; **Read the head of the feed** off, so records that appear meanwhile wait for the read |
| A record that ASM places in the feed late should not wait for the full re-walk | **Window overlap (minutes)**, for example `10` |
| `lastRun` grows too large on a large attack surface | **Deduplication lookback (days)**; the cache size is in the debug log after every fetch |
| Dashboard scores or reports take longer than the wait to arrive | **Dashboard and report timeout (seconds)**, with an `execution-timeout` above it on the command; see Known limitations |
| The security score widget should not wait for ASM | A recurring job that runs the `Group-IB ASM - Refresh Security Scores` playbook; see its README |

#### Updating and closing incidents

| Goal | Setting |
| --- | --- |
| Status changes should reach Cortex faster, or not at all | **Full re-walk interval (hours)** |
| An issue solved, ignored or marked a false positive in ASM should close its incident, or should not | **Close the incident when the issue is**, **Close the incident when the asset is** |
| Every record should open an incident, whatever its status | `None` alone in **Close the incident when the issue is** and **Close the incident when the asset is** |
| An open incident should follow every observation of its record (Cortex XSOAR) | **Deduplication lookback (days)** `0`, since an unchanged record is suppressed before it reaches the rule; **Write only changed fields to an existing incident** off to rewrite fields that already match |
| Each record should open one incident on Cortex XSOAR and never update it, or raise a new alert at every change on Cortex XSIAM and Cortex Platform | **Incident delivery** (`Automatic`, `Update incidents`, `One alert per record`) |
| The connection test should select the script of a pre-processing rule left without it, or leave the rule unchecked | **Pre-processing rule script** (`Report`, `Fill in`, `Off`) |

#### Look-alike domains and indicators

| Goal | Setting |
| --- | --- |
| Look-alike domains should be ingested as assets | **Filter by Asset Type**: select `typosq` together with the six inventory types |
| Cortex should create CVE indicators, look-alike domain indicators, or none | **Create indicators** |
| A look-alike domain indicator should be created with a verdict | **Look-alike domain verdict** (`None`, `Suspicious`, `Malicious`) |
| Each indicator should be related to the host or domain it concerns | **Relate indicators to affected assets** |

#### Playbooks

| Goal | Setting |
| --- | --- |
| The playbook of the incident's type should start on every new incident | The `RunTriagePlaybook` input of the `Group-IB ASM - Incident Postprocessing` playbook |
| A large first fetch should start fewer playbook runs, or lighter ones | **Incidents first fetch**; **Create indicators** set to `None`; **Run playbook automatically** off on the incident types |

### What the connection test checks

The test checks every setting before it reads the companies the API key can see, whether or not the
instance fetches. It refuses the instance when:

- **GIB ASM URL** is not an `https://` address;
- a filter, category, close selection, **Create indicators**, **Mask registrant data**, **Look-alike
  domain verdict**, **Incident delivery** or **Pre-processing rule script** names a value outside
  its list, or a multi-select names `None` beside another value;
- **Severity mapping override** names a label no ASM record carries, or a severity that is neither a
  name nor one of `0`, `0.5`, `1`, `2`, `3`, `4`;
- a switch, such as **Fetch incidents** or **Relate indicators to affected assets**, holds a value
  that is not a boolean;
- an **Issue / Asset / Leak incident name template** names a field no record of its collection
  carries, or a name template or the **Portal link template** cannot be rendered; the refusal names
  the placeholder in the terms of the setting, for example `{asset.name} is not a placeholder`;
- `leaks/updated` is selected next to the Leaked Credentials issues (see **Collections to fetch**);
- **Deduplication lookback (days)** is shorter than the full re-walk interval requires (see that
  setting);
- a numeric setting holds a fraction or a word where a whole number is expected, or a value out of
  range: **API page size (count)** outside 1 and the ceiling, **Number of API requests per fetch**
  outside 1 and 6, **Window overlap (minutes)** outside 0 and 1440, a negative incident budget,
  lookback or re-walk interval;
- **Deduplication lookback (days)** is `0` while each record raises one alert: with **Incident
  delivery** at `One alert per record`, or at `Automatic` on Cortex XSIAM and Cortex Platform;
- **Incidents first fetch** cannot be read as a date, or names a moment after the test runs.

With **Fetch incidents** on, it also refuses the instance when a company in **Company IDs** is not
active for the API key (`These company IDs are not active for this API key: ...`), or when no
company is selected and **Fetch every available company** is off, or it is on and the key reaches no
active company.

It then reads one record of the first selected collection for the first company it would fetch, so
an API key that lists the companies but cannot read that feed fails the test rather than the first
fetch:
``The API key lists the companies but cannot read `issues/updated` for company COMPANY_ID, the first target of the fetch: ...``.
The two requests are spaced by **Delay between API requests (seconds)**.

Last, on Cortex XSOAR, the test checks the pack's pre-processing rule as **Pre-processing rule
script** says, on an instance that fetches incidents with **Incident delivery** at `Automatic` or
`Update incidents` (see Pre-Processing Rule).

#### What every command checks

Every command, the test included, refuses:

- a **GIB ASM URL** that is not an `https://` address;
- an unusable **Severity mapping override**, **Asset incident severity**, **Leaked credential
  rows**, **Mask registrant data** or **API page size ceiling**;
- a **Maximum credential rows per record** that is a negative number, a fraction or a word;
- a **Look-alike domain severity** that names a value outside its list, or two levels for every
  look-alike domain or two for an active one;
- a value that is not a boolean in **Use system proxy settings**, **Trust any certificate (not
  secure)**, **Include raw evidence in incidents** or **Mask account contacts**;
- a **Dashboard and report timeout (seconds)** that is not a whole number from 1 to 1800;
- a **Delay between API requests (seconds)** outside 0 and 60.

#### What the fetch checks

The fetch repeats the setting checks at every run but skips the incident name templates and **Portal
link template**, which only the test validates. It does not check the IDs in **Company IDs**: a
company the key cannot see fails on its own, as described under Failures and the debug log below,
and the other companies are fetched.

## fetch-incidents

A feed is a view of the current state ordered by the record's last-seen time (for an asset, the
later of its last-seen and last-scan times), read from the newest record backward; a status change
in ASM neither moves a record nor re-emits it.

### The fetch state

Each (company, collection) pair keeps its own state in `lastRun` under `feeds`:

- `watermark` - the newest record instant a completed walk that asks with every filter has read. A
  new walk starts one second after it, or **Window overlap (minutes)** before it (see below).
- `walk` - the walk in progress when a fetch stopped on **Number of API requests per fetch**, on
  **Maximum incidents per fetch** or on the time allowance: the window it reads, the page cursor and
  how far it got. The next fetch continues it. With one request per fetch, `head_due` says whether
  the next fetch reads the head of the feed instead (see below); `widened` says that a full re-walk
  asks without the filters on values that change (see *Filters on values that change* below).
- `floor` - the start of the first walk, from **Incidents first fetch**. The first fetch stores it,
  and the walks that read no record start from it again, so a first window as short as `now` still
  reads every record stamped after it. Until the pair has read its first record, a change of the
  parameter that reaches further back moves it; after that a change takes effect only after the
  instance's fetch state is reset.
- `last_full_walk` - when the last full re-walk ended. Once **Full re-walk interval (hours)** has
  passed since then, the next walk starts from the floor instead of from the watermark.

Beside `feeds`, `lastRun` holds:

- the deduplication caches with `gib_asm_seen_schema` (see below);
- `companies_last_resolved` - the companies **Fetch every available company** found, re-resolved
  hourly;
- `next_target` - which company and collection the next iteration starts with;
- `rule_checked` and `rule_state` - when a fetch last looked at the pre-processing rule, and whether
  it read the rules itself or relied on `gibasm-check-preprocessing-rule`.

`gibasm-get-fetch-state` shows this state for each company and collection: the watermark, the walk
in progress with ASM's count, when the pair was last read, the incidents that read gave and why it
failed, and says what the fetch's last look at the pre-processing rule found. It reads the copy each
fetch leaves in the integration context after it stores `lastRun`, so it shows the state as of the
last fetch.

A fetch that failed as a whole, for example on the pre-processing rule or when every company and
collection failed, adds when and why, until a fetch delivers again. The **GIB ASM Fetch State**
widget of the pack dashboard shows the same rows, and that failure, for every enabled instance.

### The deduplication cache

The deduplication cache of a collection (`gib_asm_seen_issue_ids`, `gib_asm_seen_asset_ids`,
`gib_asm_seen_leak_ids`) holds, per company and record, two short hashes and the day the record was
last read: about 77 bytes per record.

The first hash covers what the integration writes into the incident, except what only presents the
record, such as the incident name and details, the portal link, the attribution graph and the raw
evidence. The IPs, domains and certificates the attribution path names are still hashed, through
**GIB ASM IOC IPs**, **GIB ASM IOC Domains** and **GIB ASM IOC Certificates**. The first hash also
leaves out the recency dates: last seen, last scan, scanner last seen, and an issue's detection
date, which falls back to last seen; the first-seen date is hashed. A new name or portal template
therefore re-emits nothing already ingested, and neither does a change to **Look-alike domain
verdict** or **Relate indicators to affected assets**: both apply to the incidents created after the
change.

The second hash covers the record as fixed settings would write it, so it moves only when the record
changes in ASM. It leaves out what describes the company rather than the record, its name, website
and client; for an issue or a leak the status and discovery source of its asset; and for an asset
the score and the health that ASM recomputes from its findings. A company renamed, an asset
confirmed or an asset re-scored therefore updates the open incidents and refreshes the closed ones,
and opens no new incident.

A record that changed is re-ingested and merged into its incident; one that was only seen again is
not.

`gib_asm_seen_schema` names the form of the record the hashes were taken from. When it is missing or
names another form, as after an update of the pack that changes what a record carries, the second
hashes count as unknown: a record that next arrives changed is taken as unchanged in ASM, so it
refreshes its closed incident instead of opening a new one.

An entry is refreshed every time a walk reads its record and leaves the cache **Deduplication
lookback (days)** after the last read. The lookback therefore only has to outlast the longest gap
between two reads of the same record: the full re-walk interval plus the time a re-walk takes, with
room for downtime. The setting's description gives the minimum the connection test and every fetch
accept.

Turning deduplication off, by the parameter or a lookback of `0`, discards the cache; turning it
back on re-emits every record once. The cache of a collection taken out of **Collections to fetch**
stays in `lastRun` and ages out the same way, so a collection selected again within the lookback
resumes with its cache.

### Incident delivery

**Incident delivery** decides how a record the fetch reads again reaches Cortex. `Automatic` follows
the platform: on Cortex XSOAR a changed record updates its incident through the pre-processing rule,
and on Cortex XSIAM and Cortex Platform, where the rule does not install, each record raises one
alert. `Update incidents` and `One alert per record` choose one of the two on any platform.

With one alert per record, the cache is what keeps a record to one alert. It is kept whatever **Skip
updated incidents (prevent duplicates)** says, and a lookback of `0` is refused. A record is emitted
only when the cache holds no entry for it, so a record that changed is not emitted again; its entry
is still refreshed on every read. A record read in a closing status is not emitted and its entry is
removed, so it is emitted again once it is read in a status not selected for closing.

`Update incidents` on Cortex XSIAM or Cortex Platform emits every changed record again, and each
one opens a new alert there.

### Where a walk starts

A new walk from the watermark starts one second after it, because ASM places a record in the feed by
a whole second. An ASM scan stamps every look-alike domain with the second it ran at, so starting
after that second reads those domains once rather than at every fetch.

A record that ASM places in the feed late, at or before the watermark, is read at the next full
re-walk. **Window overlap (minutes)** starts each walk that many minutes before the watermark
instead: such a record then arrives with the next fetch, the records of the overlap are read at
every fetch, and deduplication suppresses the ones read twice.

### The incident budget and the time allowance

**Maximum incidents per fetch** is a budget shared by every company and collection in one iteration.
It is checked between API pages: a walk advances a whole page at a time, so a fetch may overshoot
the cap by up to one page. Companies and collections are taken in rotation. Three minutes into an
iteration, no further company or collection is started and no further page is requested; the next
iteration starts where this one stopped.

### The head of the feed

A walk reads backward from its cursor, so a record that appears while a walk spans several fetches
is not on the pages left to it. A fetch that continues a walk an earlier fetch left unfinished
therefore reads the head of the feed first: one page of up to **API page size (count)** records,
newest first, from where a new walk would start after the newest record already read.

With **Number of API requests per fetch** at 2 or more, the head page takes one request and the walk
the rest; at 1, fetches alternate, one moves the walk and the next reads the head page, and the walk
then takes about twice as many fetches. The head page counts toward **Maximum incidents per fetch**,
and the budget and the time allowance are checked after it as after any page.

It moves neither the watermark nor the walk: later walks read its records again, and the
deduplication cache suppresses them. Without the cache, every read of the head page would emit the
same records again, so the head of the feed is read only while deduplication is on: with **Skip
updated incidents (prevent duplicates)** enabled and a **Deduplication lookback (days)** of 1 or
more, and always with one alert per record.

With **Read the head of the feed** off, a pending walk takes every request, and the records that
appear meanwhile wait for it to complete.

### Filters on values that change

Some filters select by a value that ASM changes on a record after it found the record, and that the
record carries:

- **Filter by Issue Severity** (ASM lowers a vulnerability issue's severity a few days after it
  finds it, and a person can set it by hand);
- **Filter by Asset Status (issues)** and **Filter by Asset Discovery Source (issues)** (an asset is
  confirmed or excluded, and a company list that adds it can relabel it);
- **Filter by Asset Health** (a finding solved or raised);
- **Filter by Asset Discovery Source (assets)**.

ASM serves a record that has left such a filter to no request that carries the filter, so its
incident would never be updated or closed again. On Cortex XSOAR, where **Incident delivery**
updates incidents and deduplication is on, as by default, a full re-walk therefore asks ASM without
these filters and applies them to each record itself:

- A record the filters select is handled as on any other read.
- A record they leave out that the instance fetched before still reaches its incident: an open
  incident is updated, and closed when the record is in a closing status; a closed incident is
  refreshed. The record carries `GIB ASM Outside Filters` as true, and the pre-processing rule opens
  no incident for it.
- A record they leave out that the instance never fetched is skipped, and is not remembered: it
  opens an incident once it matches the filters.
- A record that carries no value such a filter can read counts as outside it.
- A record that returns into **Filter by Issue Severity** or **Filter by Asset Discovery Source
  (assets)** with its value changed, such as an issue whose severity ASM raises again, is a change
  in ASM: when its incident is closed and ASM lists the record as active, it opens a new incident,
  as any record whose data changed does. A record that returns into **Filter by Asset Status
  (issues)**, **Filter by Asset Discovery Source (issues)** or **Filter by Asset Health** carries
  `GIB ASM Source Unchanged` as true when nothing else in it changed, since the second hash leaves
  those values out (see above), so it refreshes the newest closed incident and opens none.

Such a re-walk leaves the newest record time already read where the regular reads left it. The next
regular read, which asks with the filters, starts from that time, so ASM applies the filters again
to the records stamped since then, those the re-walk skipped among them. The regular reads and the
newest page read while a read is pending ask with every filter.

Every read asks with **Filter by Issue Category**, **Filter by Issue Test Name** and **Filter by
Asset Type**, which select by values ASM does not change on a record, with **Filter by Issue Free
Text**, which the server matches, with the status filters, sent with the closing statuses added, and
with the five **Only ... issues** switches. The record does not say whether an issue needs manual
review, was found by an active scan, has a manual severity, sits on a cloud asset or on an asset
beyond the license, so an issue whose flag ASM clears is not read again and keeps its incident in
its last state.

Telling a record fetched before takes the deduplication cache. With deduplication off, which is
possible only where incidents are updated (**Skip updated incidents (prevent duplicates)** off or a
**Deduplication lookback (days)** of `0`), the re-walk asks with every filter, and a record that
leaves one keeps its incident in its last state.

With one alert per record, as on Cortex XSIAM and Cortex Platform by default, nothing updates or
closes an alert from ASM, so the re-walk asks with every filter as well. So does every re-walk on
Cortex XSIAM and Cortex Platform, where the pre-processing rule does not install: there every
record emitted opens an alert of its own, and a record the filters leave out would open one.

With none of these filters set, a re-walk reads what it read before. With one set, it also reads the
records the filter leaves out, for example every severity of the issues instead of the critical and
high ones, so it takes more pages and therefore more fetches.

**Number of API requests per fetch** and **API page size (count)** still cap each fetch, the time
allowance still ends each iteration after three minutes, and a re-walk that does not finish in one
fetch goes on at the next. Raise **Full re-walk interval (hours)** if re-walks take too large a
share of the requests, or **API page size (count)** so that each takes fewer.

### Changing a setting

What the settings put on a record is hashed with it: the mapped severity, the close reason, the two
indicator fields, the credential rows that are copied, the registrant fields and the four issue
flags.

Changing **Severity mapping override**, **Asset incident severity**, **Look-alike domain severity**,
a close selection, **Create indicators**, **Leaked credential rows**, **Maximum credential rows per
record**, **Mask registrant data** or one of **Only manual-review issues**, **Only active-scan
issues**, **Only manual-severity issues** and **Only cloud issues** re-emits every record it affects
at its next read, and at the latest at the next full re-walk.

The second hash of such a record has not moved, so the integration sets `GIB ASM Source Unchanged`
to true for it. Where incidents are updated, the pre-processing rule updates its open incident; when
its incident is closed, the rule refreshes the newest closed incident and opens no new one (see *A
record that returns after its incident was closed* below). With one alert per record, a record
already emitted is not emitted again.

Marking a record unchanged in ASM takes the deduplication cache: **Skip updated incidents (prevent
duplicates)** on, as it is by default, and a **Deduplication lookback (days)** of 1 or more.

### Failures and the debug log

A company or collection that fails, for example on a company ID the key cannot see, is written to
the error log as `[GIBASM][fetch-incidents] COMPANY/COLLECTION failed, continuing: REASON`, and the
others are fetched. The fetch fails only when every company and collection it started failed and
none of them delivered an incident, with `Every ASM fetch target failed in this iteration: ...` on
the instance; when every target failed but incidents were read before, they are delivered, the same
text goes to the error log with `; the N incident(s) read before are delivered`, and the iteration
ends as a success. The fetch after a failed one starts with the company and collection the failed
one did not reach.

A page request that times out after 120 seconds, or whose connection drops before the answer
arrives, is not repeated within the iteration; a later iteration asks for the page again.
`gibasm-get-fetch-state` shows the last failure of each company and collection in `last_failure`.

With debug logging on, every fetch also writes:

- first, the platform the server reports and how records reach it:
  `[GIBASM][fetch-incidents] platform=PLATFORM delivery=<updates|once>`. Cortex XSIAM reports `x2`
  and Cortex Platform `unified_platform`; both deliver `once`, one alert per record. Cortex
  XSOAR delivers `updates`, through the pre-processing rule. **Incident delivery** at
  `Update incidents` or `One alert per record` overrides the platform, and the line shows the
  delivery it chose;
- for each company and collection whose fetch read the head of the feed, what the head page gave:
  `[GIBASM][fetch-incidents][COMPANY/COLLECTION] head of the feed from TIME: read=RECORDS emitted=INCIDENTS`;
- for each company and collection, a line that starts
  `[GIBASM][fetch-incidents][COMPANY/COLLECTION] emitted=...` and gives the incidents emitted, the
  records deduplication suppressed (with one alert per record, the records read in a closing status
  as well), the records a full re-walk skipped as outside the filters on values that change
  (`filtered=`), whether the incident budget was reached, the requests made, whether the walk was a
  full re-walk and whether it completed, the start of its window and the watermark, with the head
  page in every count;
- for each collection, while deduplication is enabled and the command runs in debug mode:
  `[GIBASM][fetch-incidents] deduplication cache for COLLECTION: RECORDS record(s) of COMPANIES company(ies), SIZE bytes`;
- `[GIBASM][fetch-incidents] discovered companies: [...]` when **Fetch every available company**
  resolves the list;
- when an iteration stops early:
  `[GIBASM][fetch-incidents] <time allowance|incident budget> reached before COMPANY/COLLECTION; it goes first next time`.

Warnings the `ciaops` library logs are written as `[GIBASM][sdk] ...` at info or error level, with
or without debug logging.

#### Commands that are refused or fail

A command the API or the instance refused - an unusable setting or argument, a write the API
refused, a read it answered with a 400, 403 or 404, a status change of an issue ID ASM does not
know, a `gibasm-get-dashboard-scores` call `max_age` held back - is answered in the War Room and
written to the debug log as `[GIBASM][COMMAND] refused: REASON`; any other failure keeps its
traceback in the error log.

`gibasm-change-issue-status` and `gibasm-change-asset-status` send each record in a request of its
own, and each record's row in the result says whether its status was written, refused or failed, and
why. When no record took the status, the rows are returned all the same, in the War Room and the
context, as a warning entry: the command does not fail, and a playbook branches on each row's
`outcome`. A failed row after which ASM may have applied the status says so. A request ASM answers
with a 400 is reported with ASM's own answer.

## Commands

| Command | Description | Required arguments | Optional arguments |
| --- | --- | --- | --- |
| `gibasm-list-companies` | Lists ASM companies visible to the current API key. The context holds the full API record. | - | `status`, `client_id` |
| `gibasm-get-company` | Gets a single ASM company by its ID. | `company_id` | - |
| `gibasm-get-company-logs` | Returns the action log of one ASM company in the given window. | `company_id`, `date_from`, `date_to` | - |
| `gibasm-list-partners` | Lists all ASM partners visible to the current API key. | - | - |
| `gibasm-list-clients` | Lists ASM clients visible to the current API key. A client is the purchasing entity a company belongs to; a partner account sees its clients. | - | - |
| `gibasm-get-client` | Gets a single ASM client by ID. | `client_id` | - |
| `gibasm-create-client` | Creates a new ASM client under a partner. **Affects license quota.** Requires `acknowledge_license_impact=true`. An account without a partner cannot create clients. | `name`, `country`, `partner_id`, `acknowledge_license_impact` | `industry`, `manager_id` |
| `gibasm-create-company` | Creates a new ASM company under a client. **Affects license quota.** Requires `acknowledge_license_impact=true`. | `client_id`, `root`, `name`, `acknowledge_license_impact` | `license_type`, `active_scan`, `branch`, `sub_as_root` |
| `gibasm-create-companies-bulk` | Creates several ASM companies in one request. **Affects license quota.** Requires `acknowledge_license_impact=true`. Companies the API refused are listed separately; the others are created. | `companies`, `acknowledge_license_impact` | - |
| `gibasm-update-company` | Updates an existing ASM company. **Affects license quota.** Requires `acknowledge_license_impact=true`. At least one field besides the ID is required. | `company_id`, `acknowledge_license_impact` | `name`, `branches`, `website`, `root_indicator`, `use_only_confirmed_assets`, `use_auto_resolving_cloud_assets` |
| `gibasm-get-user-logs` | Returns the portal sessions and actions of the API user in the given window. Sign-ins, sign-outs and portal actions such as creating a report are logged; API calls are not. | `date_from` | `date_to` |
| `gibasm-create-user` | Creates a new ASM user. **Affects license quota.** Requires `acknowledge_license_impact=true`. | `name`, `email`, `role`, `access_type`, `acknowledge_license_impact` | `client_id`, `partner_id` |
| `gibasm-list-issues` | Lists ASM issues for one or more companies. All filters map 1:1 to the `/api/v1/issues/updated` request body and run server-side. | `company_id` | `date_from`, `date_to`, `count`, `seq_update`, `status`, `severity`, `category`, `test_name`, `filter_string`, `manual_review`, `active_scan`, `manual_severity`, `cloud_issue`, `exceeded_asset`, `asset_discovered`, `asset_status` |
| `gibasm-get-issue` | Looks up a single ASM issue. The API has no endpoint that reads one issue by its ID, so the issue is searched for inside the requested window, page by page from the newest record backward. Same context shape as `gibasm-list-issues`. When the issue is not found, the command writes no context and reports the miss in the War Room; the raw response holds where the search stopped. | `company_id`, `issue_id` | `date_from`, `date_to`, `count`, `seq_update`, `max_pages` |
| `gibasm-get-issue-evidence` | Fetches the supporting evidence rows for one ASM issue. The row shape depends on the issue type. The rows of a leaked-credential issue are its credentials and follow the instance's `Leaked credential rows` setting, and the WHOIS data of a DNS & Domains issue follows `Mask registrant data`. | `issue_id` | `limit` |
| `gibasm-get-issue-evidence-bulk` | Fetches the supporting evidence rows for several ASM issues in one request. The bulk endpoint serves a fixed set of issue types; an issue it does not serve comes back with `supported` false and ASM's `reason`; fetch its rows with `gibasm-get-issue-evidence`. The rows of a Malware Security issue come without their first-seen and last-seen dates on this route; `gibasm-get-issue-evidence` returns them. Credential rows follow the instance's `Leaked credential rows` setting, and the War Room says how many rows of each issue it withheld; WHOIS data follows `Mask registrant data`. | `issue_ids` | `limit` |
| `gibasm-change-issue-status` | Changes the status of one or more ASM issues. Each issue goes to ASM in a request of its own, spaced by **Delay between API requests (seconds)**, and has a row of its own in the result, written, refused or failed; when no issue took the status, the rows come back as a warning entry, so the command does not fail and a playbook reads each `outcome`. The feed does not re-emit a changed issue; the next full re-walk picks the change up. | `issue_ids`, `status` | - |
| `gibasm-add-issue-comment` | Adds a free-text comment to an ASM issue. Use it to write the Cortex incident ID back to ASM for two-way traceability. The comment is visible in the portal only; the API cannot read, edit or delete it. | `company_id`, `issue_id`, `body` | - |
| `gibasm-extract-issue-iocs` | Returns the IPs, domains and certificates named on an ASM issue's attribution path, for a playbook to look up in the SOC's asset inventory. No reputation is asserted - these are the organization's own assets. The API has no endpoint that reads one issue by its ID, so the issue is searched for inside the requested window. When the path names no identifier, the War Room shows `Issue ISSUE_ID names no identifiers on its attribution path.` and the context holds `found` true with empty lists; an issue the search did not find has `found` false and empty lists. | `company_id`, `issue_id` | `date_from`, `date_to`, `count`, `seq_update`, `max_pages` |
| `gibasm-list-assets` | Lists ASM assets for one or more companies with optional type, status, discovery and health filters. | `company_id` | `date_from`, `date_to`, `count`, `seq_update`, `type`, `status`, `discover`, `has_issues` |
| `gibasm-get-company-assets` | Returns the configured attack-surface scope of a company - the confirmed and excluded domains and IPs. | `company_id` | - |
| `gibasm-change-asset-status` | Changes the status of one or more ASM assets. Each asset goes to ASM in a request of its own, spaced by **Delay between API requests (seconds)**, and has a row of its own in the result, written, refused or failed; when no asset took the status, the rows come back as a warning entry, so the command does not fail and a playbook reads each `outcome`. The ASM license counts a domain or an IP address in status `new` or `confirmed`, and a company whose `use_only_confirmed_assets` is on counts only its confirmed assets, as Group-IB documents it. Setting `confirmed` therefore brings an excluded asset into the count in any company, and a `new` one in such a company; setting `new` brings an excluded asset into the count in a company that counts new assets. The command cannot read the asset's status or the company's setting first. A refusal that reads "You don't have an access to this asset" names the company's lists as the other way to the status; `use_company_lists` takes it for one domain or IP address asset. **Affects license quota.** Requires `acknowledge_license_impact=true` to set `new` or `confirmed`; `false`, which excludes the asset, needs none. | `asset_ids`, `status` | `acknowledge_license_impact`, `use_company_lists`, `company_id`, `asset`, `asset_type` |
| `gibasm-add-assets` | Adds domains and IPs to a Group-IB ASM company's confirmed or excluded list. A domain or IP that has no domain or IP address asset in ASM becomes a permanent one with the discovery source `manual`; one that has such an asset keeps it, and the list sets that asset's status, as Group-IB documents it. `gibasm-remove-assets` takes an entry off the list but deletes no asset. A confirmed domain or IP counts toward the ASM license, as a new one does unless the company counts only its confirmed assets; an excluded one does not. **Affects license quota.** Requires `acknowledge_license_impact=true` to confirm a domain or IP. Never add a look-alike domain to either list; ASM holds it as a look-alike domain, not as a domain asset, so the list creates a second, permanent asset of someone else's domain and leaves the look-alike domain as it is. | `company_id` | `confirmed_domain`, `excluded_domain`, `confirmed_ip`, `excluded_ip`, `acknowledge_license_impact` |
| `gibasm-remove-assets` | Removes domains and IPs from a Group-IB ASM company's confirmed or excluded list. The asset stays in ASM in status `new`, which the license counts unless the company counts only its confirmed assets; ASM has no endpoint that deletes an asset. **Affects license quota.** Requires `acknowledge_license_impact=true` to take a domain or IP off the excluded list. | `company_id` | `confirmed_domain`, `excluded_domain`, `confirmed_ip`, `excluded_ip`, `acknowledge_license_impact` |
| `gibasm-list-leaks` | Lists the leaked-credential issues of one or more companies with their credential rows. The feed serves the same records `gibasm-list-issues` returns for the Leaked Credentials category, with a narrower filter set. | `company_id` | `date_from`, `date_to`, `count`, `seq_update`, `status`, `leak_records` |
| `gibasm-get-dashboard-scores` | Returns the ASM security score, its trend, issue counters and per-category scores for a company over a window. Counts are for the window, not the whole attack surface. Scores run from 0 to 10, the lower the worse. Feeds the **GIB ASM Security Score** widget of the pack dashboard. | `company_id` | `date_from`, `date_to`, `max_age`, `cache_only`, `timeout` |
| `gibasm-refresh-dashboard-scores` | Asks Group-IB ASM for the dashboard scores of several companies within a time budget, asking last for the companies ASM failed for, and keeps them for `gibasm-get-dashboard-scores` and the GIB ASM Security Score widget. On Cortex XSOAR, a recurring job that runs the Group-IB ASM - Refresh Security Scores playbook calls it, so the widget shows scores obtained outside the dashboard. Each request, the company list included, is paced by **Delay between API requests (seconds)**. | - | `company_id`, `limit`, `max_age`, `timeout`, `time_budget` |
| `gibasm-get-last-report` | Returns the most recent ASM scan report for a company. The context holds the full API record; the declared outputs are a subset. | `company_id` | `timeout` |
| `gibasm-get-short-report` | Returns the list of available ASM reports for a company. | `company_id` | `timeout` |
| `gibasm-get-report-by-id` | Returns the full content of an ASM report by ID. The context holds the full API record; the declared outputs are a subset. The War Room shows the summary `gibasm-get-last-report` shows - the report ID, the score, the scan date, the root indicators and the checks by category - not the findings. | `report_id` | `as_file`, `timeout` |
| `gibasm-get-fetch-state` | Shows where the instance's fetch stands for each company and collection - the newest feed instant read, the walk in progress with ASM's count, when the company's collection was last read, the incidents that read gave and why it failed - with what the fetch's last look at the pre-processing rule found and, when the last fetch failed as a whole, when and why. The state is the copy the last fetch left, so only an instance that fetches has one. The command adds the company names from ASM and shows the IDs alone when ASM does not list them. | - | `company_id` |
| `gibasm-check-preprocessing-rule` | Checks the pack's pre-processing rule `GIB ASM Rule All Types` as the connection test does, as the user who runs the command, and keeps the check for the fetch. Under `Pre-processing rule script` `Fill in` it selects `GIBASMIncidentUpdate` in a rule that has no script; under `Report` it fails while the rule has none. Under either it fails while the script runs as Limited User, which does not read incidents that carry roles. A fetch that cannot read the pre-processing rules goes on only after this command has checked the rule under the installed version of the pack. Run it in the War Room on the instance, as a user who may read the Pre-Process Rules settings. On an instance whose rule is not checked (`Off`, one alert per record, or Cortex XSIAM and Cortex Platform) it says so and checks nothing. | - | - |

### Paging a list command

`gibasm-list-issues`, `gibasm-list-assets` and `gibasm-list-leaks` return one page per company and a
`GIBASM.Paging` entry beside it: the cursor to pass as `seq_update` on the next call, the number of
records returned and the server's total for the filters sent. Pages run from the newest record
backward.

A cursor belongs to one company, so a call with `seq_update` names a single `company_id` and repeats
the `date_from` and `date_to` of the call that returned the cursor. Without `date_from` the API
reads its default window, the last 30 days; a cursor sent without the dates is evaluated against
that window too.

A date argument takes a day (`2025-04-01`) or an ISO timestamp, so an incident field such as
`GIB ASM First Seen` can be passed as it is.

### Command examples

`command_examples.txt` holds an example for every command except `gibasm-create-client`,
`gibasm-create-company`, `gibasm-create-companies-bulk`, `gibasm-create-user` and
`gibasm-update-company`. Each of them changes the license quota of the ASM account, so generating
the documentation from the examples creates no client, company or user.

## Indicators

**Create indicators** selects the indicator types created for fetched incidents. The fetch writes
the indicators a record yields into the **GIB ASM Indicator Data** field, which no layout shows; the
`GIBASMCreateIndicators` automation creates them and links them to the incident.

The `Group-IB ASM - Incident Postprocessing` playbook, which every Group-IB ASM incident type runs
when an incident is created, runs the automation first, on an incident that holds indicator data;
Cortex XSIAM and Cortex Platform list it as `Group-IB ASM - Alert Postprocessing`.

Each indicator has **Group-IB Attack Surface Management** as its source, the tags `Group-IB ASM` and
`Group-IB ASM: COMPANY_NAME` (the company whose attack surface it concerns, for a TIM that serves
several companies), a description of what ASM found, and the first and last seen dates of its
record; a look-alike domain takes no last-seen date from the record's last-seen time, which every
ASM scan restamps.

| Indicator type | Created for | Indicator fields | Verdict |
| --- | --- | --- | --- |
| CVE | Each CVE ID of a vulnerability issue (`GIBASM.Issue.cves`) or of a software asset (`GIBASM.Asset.cves`) | None. The description names the software and the number of known exploits when ASM has one; it names no company, host, port, version or score, since one CVE indicator stands for every host of every company the CVE is found on; each linked incident names them, the score ASM gives the finding among them. **CVE Description** and **CVSS** are not written: they are the CVE's own data, for an enrichment integration to fill | None |
| Domain | The domain of a `typosq` asset (`GIBASM.Asset.lookalike_domain`), with the tag `Group-IB ASM look-alike domain`; these assets are fetched only when **Filter by Asset Type** names `typosq` | The domain name; the registrant name only when **Mask registrant data** leaves look-alike domains unmasked | **Look-alike domain verdict**: none by default, or `Suspicious` or `Malicious` |

> **Look-alike domains are not for blocking.** ASM reports that a look-alike domain is registered,
> not that it is malicious: many are parked, for sale or registered defensively. Use these
> indicators for monitoring and for correlation with your DNS and proxy logs. Block a look-alike
> only after confirming that it is malicious. With **Look-alike domain verdict** at `None`, each
> stays out of a blocklist built from malicious indicators until a source or an analyst marks it
> malicious; `Suspicious` or `Malicious` marks every look-alike domain the instance fetches.

### Relationships

With **Relate indicators to affected assets** enabled, each CVE indicator is related (`related-to`)
to the host it was found on, and each look-alike domain impersonates (`impersonates`) the company
domain it resembles, which is what ASM found it for. The automation creates that host or domain as
an indicator without a verdict when none exists, so the organization's own hosts and domains become
indicators, and returns the relationships in a War Room entry of its own, from which the server
saves them. The setting is off by default.

### Enrichment

A CVE indicator serves vulnerability management. ASM carries no vulnerability text: its record holds
the CVE ID, the score ASM gives the finding, the software, the version and the port, so **CVE
Description**, the CVSS score and vector and the published date are left to the CVE source enabled
on the tenant. `Group-IB ASM - Issue Triage` runs `CVE Enrichment - Generic v2` on the issue's CVE
IDs, which fills **CVE Description** and the published date through IBM X-Force Exchange when it is
enabled; VulnDB, which it also queries, fills only `VulnDB` in context.

The triage runs on a new incident only when the postprocessing playbook's `RunTriagePlaybook` input
is `true` (`false` by default), or when an analyst runs it; no pack playbook enriches the CVE
indicators of a software asset. A threat intelligence integration with a `domain` command can enrich
a look-alike domain.

### Extraction from incident fields

The incident types also extract the CVE IDs from **GIB ASM CVE** (issues and assets) and the
look-alike domain from **GIB ASM Look-alike Domain** (assets), so a tenant that extracts indicators
from incident fields finds the same CVE IDs and domains there, and the automation adds their
attributes.

### Changing the indicator settings

A type left out of **Create indicators** creates no indicator and leaves its field empty; the Leak
type yields none. Where incidents are updated, a change to **Create indicators** reaches the
existing incidents by the next full re-walk at the latest (see Changing a setting). A change to
**Look-alike domain verdict** or **Relate indicators to affected assets** applies to the incidents
created after it. With one alert per record, a change applies to new alerts only.

### Command results

Command results create no indicators: every War Room entry the integration writes has indicator
extraction turned off, the report file that `gibasm-get-report-by-id` writes to the War Room with
`as_file` included, so no File indicator is created for it.

## Identifiers

Apart from look-alike domains, everything Group-IB ASM returns describes the organization's own
external attack surface: the domains, addresses, certificates and software it owns, and the findings
on them. The attribution path of an issue shows why ASM attributes the asset to you.

None of these identifiers becomes an indicator, because a playbook that blocks malicious indicators
would block your own domain; only **Relate indicators to affected assets** makes a host or a domain
the other side of a relationship, without a verdict (see Indicators). They are in context and on the
layout, for lookups in the SOC's own asset inventory and logs:

| Where | Context path |
| --- | --- |
| Attribution path of an issue, asset or leak (shown on the layout as the attribution graph) | `ioc_ips`, `ioc_domains` and `ioc_certificates` of `GIBASM.Issue`, `GIBASM.Asset` and `GIBASM.Leak` (the **GIB ASM IOC IPs**, **GIB ASM IOC Domains** and **GIB ASM IOC Certificates** fields) |
| Accounts and services named by the credential rows | `GIBASM.Leak.leak_logins` (the `GIB ASM Leak Accounts` field), `.leak_domains`, and the same on `GIBASM.Issue` for leaked-credential issues |
| Certificate, software, login-form and address attributes of an asset | `GIBASM.Asset.certificate_*`, `.software_*`, `.login_form_*`, `.asn`, `.netname`, `.ports` |
| One issue on demand | `gibasm-extract-issue-iocs` |

The `ioc` in these names stands for the identifiers on the attribution path; none of them is an
indicator of compromise.

`leak_logins` follows **Leaked credential rows**: it is empty under `redacted` and `omit`, so the
extraction cannot be used to work around the disclosure setting. The same holds for
`gibasm-get-issue-evidence`, `gibasm-get-issue-evidence-bulk` and the raw response of every command
that returns a record:

- under `signature`, the default, each password is written as its length and the number of its
  masked characters, such as `<pwd:len=8,stars=6>`;
- under `redacted` the credential rows lose the login and the password;
- under `omit` they are withheld and only the count is reported;
- under `full` the password is copied as ASM serves it, and ASM's mask leaves some characters
  visible on part of the records.

`gibasm-list-leaks` takes `leak_records` to withhold more for one call, never less.

`leak_logins` and `leak_domains` name the accounts and services of every credential row, including
the rows that **Maximum credential rows per record** leaves out of `leaks`, so a playbook that acts
on the accounts reaches all of them.

## Incident layouts

### Tabs

On Cortex XSOAR the layout of each incident type has the tabs of the other Group-IB packs:
**Incident Info**, **Group-IB ASM**, **War Room**, **Work Plan**, **Evidence Board**, **Related
Incidents** and **Canvas**; the issue layout adds a **Leaks & Darkweb** tab after **Group-IB ASM**.

On Cortex XSIAM and Cortex Platform a layout rule shows the alerts of each type in its alert
layout: the same layout, with **Incident Info** named **Alert Info** and without the blocks those
platforms do not support, which are Evidence, Team Members, Child Incidents and Linked Incidents,
and the **Evidence Board** and **Related Incidents** tabs.

### Incident Info

**Incident Info** holds the platform's standard blocks: Case Details, Investigation Data, Timeline
Information, Closing Information, Notes, Evidence, Team Members, Child Incidents, Linked Incidents
and Indicators, which lists the indicators linked to the incident. Investigation Data shows the
incident's details (below), and Timeline Information the **Remediation SLA** that the issue triage
playbook starts on an escalated issue. The **Overview** section beside them shows the record in the
standard Cortex fields (below).

### The Group-IB ASM tab

**Group-IB ASM** holds the pack's own fields, with **Group-IB ASM Issue**, **Group-IB ASM Asset** or
**Group-IB ASM Leak** first and **Raw Evidence**, the record as JSON, last. In between, the issue
and leak layouts lead with the sections most records fill; the asset layout leads with the sections
that depend on the asset type, then those that do not, such as **Attribution Graph**.

On the issue layout, **Finding Details** sits next to **Finding**, below **Group-IB ASM Issue**. It
has a row for each detail that depends on the issue type, such as the CVE, the score ASM gives the
finding, the software, version and port of a vulnerability, or the issuer and validity dates of a
certificate. A list is joined with commas, and a detail the integration has no label for keeps the
name ASM gives it. `GIBASM.Issue.addition_info` holds the details as served.

**Affected Asset** names the asset of the issue with **GIB ASM Asset ID**, its ID in ASM: the **GIB
ASM ID** of the asset's own incident and the ID `gibasm-change-asset-status` takes. The leak
layout's **Affected Asset** shows it as well.

### The Leaks & Darkweb tab

The **Leaks & Darkweb** tab of the issue layout opens with a **Summary** section, rendered by
`GIBASMLeaksSummary` from the tab's fields (never a password or a post's text), followed by **Leaked
Credentials**, **Leaked Records** and **Darkweb Mentions**: the first two are filled for
leaked-credential issues, the third for darkweb-mention issues. For an issue of any other category,
the Summary says that the tab does not apply.

**Darkweb Mentions** lists the darkweb posts that name the issue's asset, one row per post: the time
it was posted (in UTC), the forum or channel, the author, the topic and an excerpt. The excerpt is
one line of at most 300 characters around the first mention of the asset, or the opening of a post
whose text does not contain it. Treat it as untrusted text.

### The Look-alike Domain and Registration & Ownership sections

The **Look-alike Domain** section of the asset layout shows the signals to judge the domain by: the
HTTP status it answers with, where it redirects, its mail exchanger and the threats ASM reports. ASM
calls a look-alike domain a typosquat (asset type `typosq`), so the section's fields after the first
are named **GIB ASM Typosquat ...**. Its first field, **GIB ASM Look-alike Domain**, holds the
domain when the instance creates look-alike domain indicators; **GIB ASM Asset** always does. Its
last field, **GIB ASM Typosquat Owner**, holds the registrant, which reads `[masked]` by default
(see Registrant data).

The **Registration & Ownership** section shows the registrar of a domain and its registrant (**GIB
ASM Owner**, **Registration Email**), evidence for the ownership decision unless **Mask registrant
data** masks them.

### Fields no layout shows

No layout shows **GIB ASM Close Reason**, **GIB ASM Skip Unchanged Updates**, **GIB ASM Source
Unchanged**, **GIB ASM Outside Filters** or **GIB ASM Indicator Data**: they carry what the instance
decided to the pre-processing rule and to `GIBASMCreateIndicators`.

### Cortex fields

The mapper also fills standard Cortex fields, which every incident type has on Cortex XSOAR, Cortex
XSIAM and Cortex Platform, so searches, dashboards and playbooks built on those fields find
Group-IB ASM incidents as well. The pre-processing rule keeps them current on an open incident.

| Field | Issue | Asset | Leak |
| --- | --- | --- | --- |
| **External Link** | The portal link | The portal link | The portal link |
| **External Category Name** | The ASM category | What the asset is, for example `Domain asset`, `Software asset` or `Look-alike domain` | `Leaked Credentials` |
| **Sub Category** | The ASM issue type | The asset type | The leak source types, sorted |
| **Asset Name** | The asset | The asset | The asset |
| **Domain Name** | The asset when it is a domain | The asset when it is a domain, a look-alike domain included, and the domain a login form is served on | The asset when it is a domain |
| **Device External IPs** | The asset when it is an IP address | The asset when it is an IP address | - |
| **ASN** | - | The autonomous system of an IP or IP-range asset | - |
| **Registration Email** | - | The registration contact email of a domain, unless **Mask registrant data** masks it | - |
| **Affected Hosts** | The asset | - | - |
| **MITRE Technique ID**, **MITRE Technique Name** | The techniques ASM gives the issue | - | The techniques ASM gives the leak |
| **CVE ID** | The CVE IDs of a vulnerability issue | The CVE IDs of a software asset | - |
| **Vulnerable Product** | The software and version of a vulnerability issue | The software and version of a software asset | - |
| **Alert tags** | - | The asset's tags, comma-separated | - |
| **External Status** | The ASM status | The ASM status | The ASM status |
| **External Severity** | The ASM severity | The asset's health: the level of its worst open finding, `has issues` when ASM names no level, or `clean` | The ASM severity |
| **External System ID** | The issue ID | The asset ID | The leak ID |

The hosts the credential rows name are not in **Domain Name**: they are the services the leaked
credentials were for, often a third party's. They are in **GIB ASM Leak Domains**, as **Leaked
credential rows** discloses them. The pack's own fields keep the values of the table, on the
**Group-IB ASM** tab and, for the leak and darkweb sections of an issue, on the **Leaks & Darkweb**
tab. **ASN** and **Registration Email** have no pack field: the asset layout shows the two Cortex
fields on the **Group-IB ASM** tab, in its **Network** and **Registration & Ownership** sections.

### Details and labels

#### Incident names

The name of an incident follows the name template of its collection, and without one the built-in
name, which is made to tell records apart in an incident list:

| Collection | Built-in name | Examples |
| --- | --- | --- |
| Issues | `{headline} - {asset} [{short_id}]` | `Server uses old protocol: TLS1.1 on port 8443 - 198.51.100.3 [1f2e3d4c]`; `Server supports weak ciphers on port 2053 - 198.51.100.22 [5a6b7c8d]`; `CVE vulnerability - CVE-2099-1101 on port 80 - 203.0.113.20 [a1b2c3d4]`; `CVE vulnerability - CVE-2099-1001, CVE-2099-1002, CVE-2099-1003 +17 - 203.0.113.11 [b2c3d4e5]` |
| Assets | `{asset_category}: {asset_label} - {vulnerable_product} - {typosquat_root_domain} [{short_id}]` | `Domain asset: www.example.com [1a2b3c4d]`; `Software asset: 198.51.100.12 - nginx [5e6f7a8b]`; `SSL certificate asset: www.example.com - CERTIFICATE_HASH [9c0d1e2f]`; `Look-alike domain: examp1e.example - example.com [2f3e4d5c]` |
| Leaks | `Leaked credentials: {leak_type} - {asset} - {count_text} - {leak_date} [{short_id}]` | `Leaked credentials: Combolist - example.com - 12 accounts - 2026-07-17 [7b8c9d0e]` |

Every built-in name ends with `short_id`, the first eight characters of the record ID; the full ID
is in **GIB ASM ID** and **External System ID**. The category of an issue is not in its name: it
repeats what the type says.

The placeholders of the built-in names:

- `headline` is the type with the CVEs of a vulnerability issue and its port when the record names
  one (`on ports 80, 443` on two ports), otherwise the first sentence of the reason ASM gives, or of
  the issue's long description when there is no reason; that sentence loses a closing `.` or `!` and
  is cut at 90 characters. `headline` is the type alone when the record gives no CVE, reason or
  description.
- `cve_label` spells out up to three CVE IDs in sorted order and counts the rest, while
  `GIBASM.Issue.cve_id` holds every ID.
- `port_text` lists the issue's ports in numeric order, for a template such as
  `{type} - {asset}:{port_text}`, which reads `Open port - 203.0.113.10` on an issue without a port.
- `asset_label` is the asset value, with the common name of a certificate before it, since ASM names
  a certificate by its hash.
- `leak_type` lists the source types of a leak in sorted order, so `Combolist, Stealer logs cloud`
  and `Stealer logs cloud, Combolist` are one value.
- `count_text` counts the credential rows (`1 account`, `12 accounts`), under every **Leaked
  credential rows** mode.
- `leak_date` is the UTC day of the leak, from the first scanner observation or, without one, the
  first-seen date of the record.

An empty field drops the separator next to it (spaces around at most one of `- : | / , ;`), so an
asset without a look-alike root reads `Software asset: 198.51.100.12 - nginx [5e6f7a8b]`; a literal
that says more, such as parentheses or the brackets around the ID, stays.

Where incidents are updated, an open incident takes the current name when its record next arrives
changed, as **Skip updated incidents (prevent duplicates)** says.

#### Details

The details of an incident, in Investigation Data, are a plain-text summary of its record. For an
issue they say why ASM raised it, explain the check and list the issue's main attributes. An asset's
summary names what was discovered, with its status, health and the attributes of its type, and a
leak's names the leak, its count and domains, why it was raised and the accounts as **Leaked
credential rows** discloses them.

When **Maximum credential rows per record** leaves rows of a leak or leaked-credential issue out,
its details say how many, for example
`Credential rows not copied: 1250 (Maximum credential rows per record)`. A masked registrant is left
out, and the pre-processing rule keeps the details current.

#### Labels

Every incident also carries labels that a search can match, for example
`labels.type:"Group-IB ASM Asset" and labels.value:"example.com"`. Labels are written once, when the
incident is created, so they hold only what never changes about a record:

| Label | On | Value |
| --- | --- | --- |
| `Group-IB ASM Company` | Every incident | The company name |
| `Group-IB ASM Company ID` | Every incident | The company ID |
| `Group-IB ASM Collection` | Every incident | The collection, `issues/updated`, `assets/updated` or `leaks/updated` |
| `Group-IB ASM Category` | Every incident | The issue or leak category, or the asset category (`Domain asset`, `Look-alike domain`) |
| `Group-IB ASM Type` | Issues and leaks | The issue or leak type |
| `Group-IB ASM Asset` | Every incident | The asset the record concerns |
| `Group-IB ASM Asset Type` | Assets | The asset type as ASM names it (`domain`, `ip`, `ip_range`, `ssl`, `software`, `login_form`, `typosq`) |
| `Group-IB ASM Leak Type` | Leaks | The leak source types, sorted |

A label without a value is left out. Status and severity are not labels, because a label holds the
value of the fetch that created the incident, while the update path keeps **GIB ASM Status**, **GIB
ASM Severity**, **External Status**, **External Severity** and the incident severity current. Search
and filter on the fields for those.

## Registrant data

**Mask registrant data** selects the registrant data that reads `[masked]` wherever the integration
writes it. An empty value, or the dash ASM writes for one, is never masked: the raw response keeps
the dash, the incident field reads empty.

| Selection | What reads `[masked]` | Where |
| --- | --- | --- |
| `Look-alike domains`, the default | The registrant of a look-alike domain, which can name a person, a privacy service or a domain seller | **GIB ASM Typosquat Owner**, `GIBASM.Asset.typosquat_owner`, the raw evidence field, and the raw response of `gibasm-list-issues`, `gibasm-get-issue`, `gibasm-extract-issue-iocs`, `gibasm-list-assets` and `gibasm-list-leaks` |
| `Own domains` | The registrant name and email of the organization's own domains; the registrar stays shown | **GIB ASM Owner**, **Registration Email**, `GIBASM.Asset.owner` and `GIBASM.Asset.email`, the raw evidence field of an asset and the raw response of `gibasm-list-assets` |
| `Issue evidence` | The WHOIS data in the evidence rows of DNS & Domains issues | The context, the War Room entry and the raw response of `gibasm-get-issue-evidence` and `gibasm-get-issue-evidence-bulk` |

A kind left out of the selection is copied as ASM serves it, and `None` alone masks nothing. With
`Own domains` selected, the surface owner decides whether a domain belongs to the organization from
its attribution graph alone. Where incidents are updated, a change to `Look-alike domains` or
`Own domains` reaches the existing incidents by the next full re-walk at the latest (see Changing a
setting).

## Account contacts

**Mask account contacts**, on by default, writes three values of the account commands as `[masked]`
in the context, the War Room entry and the raw response:

| Value | Command |
| --- | --- |
| The email of the account manager of a partner or a client (`managerEmail`) | `gibasm-list-partners`, `gibasm-list-clients`, `gibasm-get-client` |
| The login of the API user whose portal sessions the log lists (`userId`, in the raw response) | `gibasm-get-user-logs` |
| The address each portal sign-in came from (`value.x_real_ip`) | `gibasm-get-user-logs` |

A value that says there is none, such as an account manager ASM leaves empty, is kept as served.
Turn the setting off to copy the account contacts and the sign-in addresses into Cortex as ASM
serves them.

## Pre-Processing Rule

### What the rule does

`GIB ASM Rule All Types` runs the `GIBASMIncidentUpdate` script for every incoming record with a
non-empty `gibasmid`. The script finds the open incidents with that identifier page by page, without
a time bound (the rule's own 30-day period does not limit it), and writes each one's fields through
a single `setIncident` call: the pack's fields, the Cortex fields the mapper fills, the
name, severity, occurrence time and details, so a name or severity an analyst set by hand is
replaced when the record next arrives changed. The fields Cortex XSOAR and the analyst own, the
**Remediation SLA** among them, are left alone.

When the incoming record names a company, only that company's incidents count as its duplicates.
Closed incidents are not reopened.

The rule installs on Cortex XSOAR only; on Cortex XSIAM and Cortex Platform the fetch keeps each
record to one alert instead, unless **Incident delivery** says otherwise (see fetch-incidents).

### A rule without its script

An installation or an update of the pack can leave the rule without its script. The rule then drops
nothing: a record the integration fetches again, or that a second instance fetches, opens another
incident, and a record in a closing status opens an active one. **Pre-processing rule script**
decides what pressing **Test** on an instance that fetches incidents does about it:

- `Report`, the default - the test fails and says how to select the script. The integration reads
  the rule and never changes it.
- `Fill in` - the test selects `GIBASMIncidentUpdate` in the rule and saves it. If it cannot, the
  test fails and asks you to select the script by hand.
- `Off` - the test leaves the rule unchecked.

With `Report` or `Fill in`, the test also fails when it cannot read the pre-processing rules, and
the message names the HTTP status the server answered: press **Test** as a user who may read the
**Pre-Process Rules** settings, check the rule by hand, or select `Off`.

The test of an instance that does not fetch never fails over the rule, so fetch can be enabled
afterward; under `Fill in` it selects the script where it can.

A fetch looks at the rule too, on every run, since an installation of the pack, of the same version
too, can empty the rule's script. Under `Fill in` it tries to select the script, which the server
may not let a fetch do. While the rule has no script, under `Report` or `Fill in`, the fetch stops
with an error on the instance that says what to do, and no incident is fetched until you select the
script by hand or press **Test** under `Fill in`.

A fetch that cannot read the pre-processing rules relies on `gibasm-check-preprocessing-rule`. The
command runs the connection test's check as the user who runs it and keeps a note of it with the
version of the pack (a connection test cannot keep one: the server does not store what a test writes
to the integration context). The fetch goes on only when the command has checked the rule under the
installed version; otherwise it stops with an error that asks you to run it, and no incident is
fetched.

So no instance fetches with a rule nobody could check, and after an update of the pack, which can
empty the rule's script, the fetch waits for a new check. If the command cannot read the rules
either, check the rule by hand and select `Off`.

`gibasm-get-fetch-state` and the **GIB ASM Fetch State** widget show a fetch that stopped, with the
reason.

The rule is checked only with **Incident delivery** at `Automatic` or `Update incidents`; an
instance that gives each record one alert skips the check. A rule that is disabled, or that runs
another script or action, is left as it is.

Press **Test** on an instance after every installation or update of the pack: it says when the rule
was left without its script. To select the script, open `GIB ASM Rule All Types` under
**Pre-Process Rules**, select `GIBASMIncidentUpdate` and save the rule.

### The script's Run as

The connection test and `gibasm-check-preprocessing-rule` also read the script's **Run as** and fail
while it is Limited User (DBotWeakRole), under `Report` and `Fill in` alike. `GIBASMIncidentUpdate`
runs as DBotRole. Under Limited User (DBotWeakRole) `getIncidents` does not return incidents that
carry roles, so a playbook or an administrator that gives Group-IB ASM incidents roles would make
their records open duplicates.

The role serves the rule only. The script works on an incident that is not created yet, as a rule
passes it; run on an incident that already exists, from the War Room or a playbook, it changes
nothing and says so.

A Run as changed by hand must stay a role that can read every Group-IB ASM incident. An update of
the pack does not change the Run as of a script that is already installed. To change it, detach the
script on the Scripts page, set Run as and save (Cortex XSOAR 6 changes Run as without detaching),
then check that the rule still names the script. A detached script gets no updates from the pack.

### What the instance tells the script

Two instance settings, and what the fetch found out about the record, reach the script on the record
itself, because a pre-processing script reads no instance parameter. The integration writes all four
into every fetched record, the mapper puts them into the `GIB ASM Close Reason`,
`GIB ASM Skip Unchanged Updates`, `GIB ASM Source Unchanged` and `GIB ASM Outside Filters` incident
fields, and the script reads them from there. None of these fields is on a layout.

- **Write only changed fields to an existing incident** (on by default) - an incident whose ASM
  fields already match the incoming record is left untouched, and otherwise only the fields that
  differ are written. A field that comes back in another shape than it was written does not count as
  a change: a Cortex multi-select field the mapper fills with one value (External Category Name,
  External Severity, External Status, External System ID) is returned by `getIncidents` as a list,
  and the script reads the list and the value as the same content, as it does a timestamp that lost
  its offset, a number stored as text or a multi-select reordered.
- **Close the incident when the issue is** / **Close the incident when the asset is** - a record
  that arrives in a selected status (a closing status) closes its open incident. The fields are
  written first, so the closed incident shows the status that closed it, and `closeInvestigation`
  runs second with the reason below and a note naming the ASM status.
- `GIB ASM Source Unchanged` - true when the record came again although its own data in ASM did not
  change since the last fetch: a setting or an update of the pack changed what it carries (see
  fetch-incidents), or ASM changed only what describes something else, the company's name, website
  or client, an asset's score or health, or the status or discovery source of the asset an issue or
  a leak sits on. Such a record updates its open incident like any other; with none open, it
  refreshes the newest closed incident (see below).
- `GIB ASM Outside Filters` - true when a full re-walk read the record without the instance's
  filters on values that change, and the record, fetched before, no longer matches them (see
  *Filters on values that change*). Such a record updates or closes its open incident, refreshes the
  newest closed one, and opens none.

### Closing an incident

A record that arrives in a closing status closes its open incident with the reason below.

| Record | ASM status | Cortex XSOAR close reason |
| --- | --- | --- |
| Issue, leak | `solved` (also when ASM reports it as `Manually solved`) | Resolved |
| Issue, leak | `false positive` | False Positive |
| Issue, leak | `ignored` | Other |
| Asset | `confirmed` | Resolved |
| Asset | `false` | False Positive |

The close comes at the next full re-walk after the status change: within **Full re-walk interval
(hours)**, 24 by default, plus the time one re-walk takes, since the interval counts from the end of
the previous re-walk. A 1-6 hour interval closes sooner; each re-walk reads the collection from the
first-fetch floor, so a shorter interval makes more API requests. Selecting another status later
closes the incidents of records already in that status at the next full re-walk.

### What opens an incident

The close selections also decide what opens an incident:

- A record that arrives in a closing status and has no incident opens none. A first fetch therefore
  leaves out the issues already solved, ignored or marked a false positive and the assets already
  confirmed or rejected, and the incident list holds what still needs a decision. If the record
  becomes active again, it opens an incident then.
- **Filter by Issue Status**, **Filter by Leak Status** and **Filter by Asset Status (assets)** are
  sent with the closing statuses added. The filter decides which records open an incident; a record
  that later leaves the filtered statuses for a closing one is still read and closes its incident. A
  status that neither the filter nor the close selection names is not fetched, so an incident whose
  record moves into it keeps the last state that was read.
- The filters on values that change, such as **Filter by Issue Severity** and **Filter by Asset
  Health**, decide which records open an incident as well. Where incidents are updated and
  deduplication is on, a record fetched before that leaves such a filter is still read at the full
  re-walk: it updates or closes its incident and opens none (see *Filters on values that change*).
- Select `None` alone in a close selection to open an incident for a record in any status and close
  none. Incidents that were already closed stay closed.

### A record that returns after its incident was closed

When a record comes back with no open incident, in one of the statuses below, it refreshes its
newest closed incident and opens no new one:

| Record | ASM status |
| --- | --- |
| Issue, leak | `under review`, `solved` (also `Manually solved`), `ignored`, `false positive` |
| Asset | `confirmed`, `false` |

These are the statuses the pack's playbooks and analysts write when they act on a finding. The write
changes the record, so the next full re-walk brings it back.

An incident whose record is in any other status, such as `detected` or `new`, was closed while ASM
listed the record as active, or its record has become active again since the close.

It was closed over an active record when an analyst closed it without a status write, the asset
playbook's look-alike domain branch closed it (it writes no status), or the leak playbook ran with
`WriteBackStatus` set to `false`.

When the record's data changes in ASM, it opens a new incident. When it comes back only because a
setting or an update of the pack changed what it carries, or ASM changed only the name, website or
client of its company, the status or discovery source of an issue's or a leak's asset, or an asset's
score or health, `GIB ASM Source Unchanged` is true, and it refreshes the newest closed incident and
opens no new one, as a record in the statuses above does. So does a record that the instance fetched
before and that the filters on values that change now leave out (`GIB ASM Outside Filters` is true;
see *Filters on values that change*).

Telling these apart takes the deduplication cache: **Skip updated incidents (prevent duplicates)**
on, as it is by default, and a **Deduplication lookback (days)** of 1 or more.

Where incidents are updated, a status that `gibasm-change-issue-status` or
`gibasm-change-asset-status` writes, by hand or in a playbook, makes the next fetch forget what it
last read of each record that took the status. The next read of each, at the latest at the next full
re-walk, reaches the pre-processing rule even when the record is as it was before the write, for
example because the status was set back in ASM in between. A record that is active again then opens
a new incident if its incident was closed.

## Known limitations

### Platforms

- The pre-processing rule, the dashboard, its widget scripts `GIBASMDashboardWidget` and
  `GIBASMFetchStateWidget`, and the `Group-IB ASM - Refresh Security Scores` playbook install on
  Cortex XSOAR only. On Cortex XSIAM and Cortex Platform an alert, once raised, is neither
  updated nor closed from ASM; with **Incident delivery** at `Update incidents`, each change raises
  a new alert there instead.

### Fetch

- With deduplication on, a fetch reads one page at the head of the feed while a walk is pending;
  when more records appear during the walk than that page holds, the rest wait for the walk to
  complete. With deduplication off, which is possible only where incidents are updated (**Incident
  delivery** at `Update incidents`, or `Automatic` on Cortex XSOAR), or with **Read the head of the
  feed** off, every record that appears during a walk waits for it.
- With **Window overlap (minutes)** at `0`, a record that ASM places in the feed late, at or before
  the newest record already read, waits for the next full re-walk.
- A full re-walk reads everything since the first-fetch floor, so it grows with the history the
  instance has accumulated. With one request per fetch and the head of the feed read, it moves every
  second fetch. On a large attack surface raise **Number of API requests per fetch** or **API page
  size (count)**, or turn **Read the head of the feed** off, so that a re-walk completes within a
  few intervals. On Cortex XSOAR, where **Incident delivery** updates incidents and deduplication is
  on, a re-walk with a filter set on a value that changes, such as **Filter by Issue Severity**,
  also reads the records the filter leaves out (see *Filters on values that change*).
- With an **Only ... issues** switch on, an issue whose flag ASM clears is not read again, so its
  incident keeps its last state and is not closed from ASM: the record does not say whether the flag
  is set, so every read asks with the switch.
- An incident holds the first **Maximum credential rows per record** credential rows of a leak, 1000
  by default, in **GIB ASM Leak Records** and **GIB ASM Evidence**; its count, accounts and domains
  cover every row. `gibasm-get-issue-evidence` returns the evidence rows of a leaked-credential
  issue, its credential rows, as **Leaked credential rows** discloses them, and this setting does
  not cut them: the command's `limit` bounds the rows in the context and the War Room, and its raw
  response keeps every row the API served.

### Commands

- The ASM API has no endpoint that reads one issue by its ID, so `gibasm-get-issue` and
  `gibasm-extract-issue-iocs` search the requested window page by page; without `date_from` the
  window is the API's default, the last 30 days. Widen the window or raise `count` or `max_pages` if
  they report a miss. The raw response of a miss holds only the cursor and the server's total of the
  last page read; to search further back, pass that cursor as `seq_update` with the same dates and a
  single `company_id`.
- The administration commands report a refusal, which is an HTTP 400 or 403 answer with a JSON body,
  or a 200 or 207 whose body states one, in the API's own words - its `error`, `message`, `detail`
  or `errors` text: a license limit (`Client ... reach limit of N active companies`), a field the
  API could not read - or as `HTTP STATUS: BODY_EXCERPT` when the body carries none.
- `gibasm-create-companies-bulk` lists the companies the API refused, each with its reason, beside
  the ones it created.
- The create commands and `gibasm-add-issue-comment` are not sent again after a server error (5xx),
  a timeout or a lost connection once the request went out, or an answer that broke off or could not
  be read: ASM may already have applied them, so the command reports the outcome as unknown. A
  refusal the API answered with a 4xx is never reported as unknown: the write was not applied. The
  ASM portal shows whether the write went through; check it before running the command again.
- A comment posted with `gibasm-add-issue-comment` is visible in the portal only; the API offers no
  way to read, edit or delete it, so running the command again may leave two comments.

### Asset status and the license

- `gibasm-change-asset-status` can be refused: ASM answers a status change it refuses with "You
  don't have an access to this asset". The row's reason then names the way out. The company's
  confirmed and excluded lists set the status of a domain's or an address's own asset, as Group-IB
  documents it: `use_company_lists=true` takes that way for one asset after such a refusal, once the
  company's assets show the value under that asset ID (a value that is not the asset's own would
  become a new asset of the company), the asset playbook's `UseCompanyLists` input, off by default,
  asks for it, and `gibasm-add-assets` writes the lists directly. The value stays on the list.
  Confirming takes `acknowledge_license_impact=true`. A value on the confirmed list can also become
  a starting point of ASM's discovery, so the subdomains and addresses found from it can join the
  company and count toward the license.
- Never add a look-alike domain to either list: ASM holds it as a look-alike domain, not as a domain
  asset, so the list creates a second, permanent asset of someone else's domain and leaves the
  look-alike domain as it is.
- The ASM license counts the domains and IP addresses in status `new` or `confirmed` that were
  active in the last 14 days, as the ASM user manual documents it, and only the confirmed ones in a
  company that counts only its confirmed assets (below). A domain or address that
  `gibasm-add-assets` confirms therefore counts toward the license, and one the command excludes, in
  status `false`, does not.
- `gibasm-remove-assets` returns an asset to status `new`: an excluded asset taken off its list
  counts from then on unless the company counts only its confirmed assets, and taking one off takes
  `acknowledge_license_impact=true`; a confirmed one taken off its list adds nothing to the count.
- A company's `useOnlyConfirmedAssets` (`use_only_confirmed_assets` of `gibasm-update-company`)
  makes ASM scan only its confirmed assets and, as Group-IB documents it, count only those toward
  the license.
- `gibasm-change-asset-status` brings an excluded asset into the count when it sets `confirmed` on
  it, or `new` in a company that counts new assets, and in a company that counts only its confirmed
  assets it brings in a `new` asset when it confirms it. It cannot read the asset's status or the
  company's setting first, so it takes `acknowledge_license_impact=true` for `new` and `confirmed`,
  which the asset playbook passes when the analyst confirms an asset as the organization's own;
  `false` needs none.

### Dashboard scores and reports

- `gibasm-get-dashboard-scores` without dates reports ASM's default window: the counters cover the
  last seven days and today up to the request, while the score series (`graph`) ends with
  yesterday's report. The `percentage` values the API reports are period-over-period deltas, not
  shares.
- ASM computes dashboard scores on request; a dashboard or report request can take several minutes
  on a loaded platform. The dashboard and report commands wait **Dashboard and report timeout
  (seconds)** for the answer, or their `timeout` argument for one call.
- Cortex stops a command at its own timeout, so run a command that should wait longer with an
  `execution-timeout` above that value, for example
  `!gibasm-get-last-report company_id=COMPANY_ID timeout=900 execution-timeout=960`. In a playbook,
  pass `execution-timeout` to the task, as the refresh playbook's `ExecutionTimeout` input does, or
  set the task's **Execution timeout (seconds)**. Cortex XSOAR also documents a server configuration
  for every instance, `INTEGRATION_NAME.COMMAND_NAME.timeout`, in minutes.
- A request that runs out of time, or that ASM answers with a server error, fails and is not sent
  again. Run it again after a pause; the refresh job does so on its next run.
- `gibasm-get-dashboard-scores` keeps each answer per company and window. With `max_age` it answers
  from the kept scores while its last request for them is at most that many minutes old, whether ASM
  answered it, is still computing it or failed. A request that kept no outcome 45 seconds past its
  wait, because Cortex stopped its run, counts as failed. After a failure, a call that can wait at
  least twice as long as the failed request and at least a minute longer asks again, and so does a
  call without `max_age`. With `max_age`, a failed request returns the kept scores with the failure
  in `refresh_error`; `retrieved_at` says when ASM gave them and `from_cache` whether they came from
  ASM for this call. `cache_only` reads the kept scores alone.
- The `GIB ASM Security Score` widget asks with `max_age` 60, so a render asks ASM about a company
  at most once an hour, and again within the hour only after a failed request and with a wait at
  least twice that request's and at least a minute longer; the widget shows the time ASM gave each
  score.
- When ASM takes longer than a render can wait, no render obtains a score: run the
  `Group-IB ASM - Refresh Security Scores` playbook from a recurring job, which refreshes the kept
  scores with `gibasm-refresh-dashboard-scores` outside the dashboard.

## Command reference

<!-- command-reference:start -->

### gibasm-list-companies

Lists ASM companies visible to the current API key. The context holds the full API record.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `status` | No | A comma-separated list of company statuses to list. Default: `active`. Values: `active`, `deleted`. |
| `client_id` | No | The ASM client whose companies are listed. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Company.id` | string | The company ID. |
| `GIBASM.Company.name` | string | The company name. |
| `GIBASM.Company.status` | string | The company status. |
| `GIBASM.Company.website` | string | The company website. |
| `GIBASM.Company.clientId` | string | The ID of the client the company belongs to. |
| `GIBASM.Company.branch` | string | The industry-segment branches of the company. |
| `GIBASM.Company.score` | number | The current posture score of the company, 0 to 10, the lower the worse. |
| `GIBASM.Company.footprint.domains` | number | The domains scanned in the most recent scan. |
| `GIBASM.Company.footprint.ip` | number | The IPs scanned in the most recent scan. |
| `GIBASM.Company.reportValuesDates.date` | string | The day of one of the last daily posture scores, as `Mon DD`. |
| `GIBASM.Company.reportValuesDates.value` | number | The posture score on that day. |

### gibasm-get-company

Gets a single ASM company by its ID.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Company.id` | string | The company ID. |
| `GIBASM.Company.name` | string | The company name. |
| `GIBASM.Company.website` | string | The company website. |
| `GIBASM.Company.clientId` | string | The ID of the client the company belongs to. |
| `GIBASM.Company.clientName` | string | The name of the client the company belongs to. |
| `GIBASM.Company.branches` | string | The industry-segment branches of the company. |
| `GIBASM.Company.licenseType` | string | The provisioned ASM license type. |
| `GIBASM.Company.activeScan` | boolean | Whether active scanning is enabled for the company. |
| `GIBASM.Company.licensedAssets` | unknown | The licensed asset counters as ASM serves them. It can be empty; do not read it as the license count. |
| `GIBASM.Company.useOnlyConfirmedAssets` | boolean | Whether ASM scans only the company's confirmed assets and, as Group-IB documents it, counts only those toward the license. |
| `GIBASM.Company.useAutoResolvingCloudAssets` | boolean | Whether ASM resolves cloud assets automatically. |

### gibasm-get-company-logs

Returns the action log of one ASM company in the given window.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The ASM company ID. |
| `date_from` | Yes | The start date (YYYY-MM-DD). An ISO 8601 timestamp counts as its UTC day. |
| `date_to` | Yes | The end date (YYYY-MM-DD). An ISO 8601 timestamp counts as its UTC day. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.CompanyLog.companyId` | string | The company the entry belongs to. |
| `GIBASM.CompanyLog.companyName` | string | The company name. |
| `GIBASM.CompanyLog.timestamp` | date | The log entry timestamp. |
| `GIBASM.CompanyLog.action` | string | The recorded action. |
| `GIBASM.CompanyLog.reason` | string | The subject of the action. |
| `GIBASM.CompanyLog.value` | unknown | The value of the log entry. |

### gibasm-list-partners

Lists all ASM partners visible to the current API key.

#### Input

No arguments.

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Partner.id` | string | The partner ID. |
| `GIBASM.Partner.name` | string | The partner name. |
| `GIBASM.Partner.subscribeStart` | date | The start of the partner's subscription. |
| `GIBASM.Partner.subscribeEnd` | date | The end of the partner's subscription. |
| `GIBASM.Partner.region` | string | The partner region. |
| `GIBASM.Partner.country` | string | The partner country code. |
| `GIBASM.Partner.managerEmail` | string | The account manager email; `[masked]` while **Mask account contacts** is enabled. |

### gibasm-list-clients

Lists ASM clients visible to the current API key. A client is the purchasing entity a company belongs to; a partner account sees its clients.

#### Input

No arguments.

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Client.id` | string | The client ID. |
| `GIBASM.Client.name` | string | The client name. |
| `GIBASM.Client.status` | string | The client status. |
| `GIBASM.Client.country` | string | The client country code. |
| `GIBASM.Client.industry` | string | The client industry segment. |
| `GIBASM.Client.managerEmail` | string | The account manager email; `[masked]` while **Mask account contacts** is enabled. |

### gibasm-get-client

Gets a single ASM client by ID.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `client_id` | Yes | The ASM client ID. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Client.id` | string | The client ID. |
| `GIBASM.Client.name` | string | The client name. |
| `GIBASM.Client.managerEmail` | string | The account manager email; `[masked]` while **Mask account contacts** is enabled. |
| `GIBASM.Client.status` | string | The client status. |
| `GIBASM.Client.country` | string | The client country code. |
| `GIBASM.Client.industry` | string | The client industry segment. |

### gibasm-create-client

Creates a new ASM client under a partner. **Affects license quota.** Requires `acknowledge_license_impact=true`. An account without a partner cannot create clients.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `name` | Yes | The client display name. |
| `country` | Yes | The two-letter ISO country code. |
| `partner_id` | Yes | The Group-IB partner the client is created under. The API refuses a client without one; `!gibasm-list-partners` lists the partners the account can see. |
| `industry` | No | The industry segment string. |
| `manager_id` | No | The manager ID. |
| `acknowledge_license_impact` | Yes | Whether the license impact is acknowledged. Creating a client affects license quota on the Group-IB ASM account. Set this to `true` explicitly to confirm the operation. Values: `true`, `false`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Client.id` | string | The ID of the created client, taken from `clientId` of the API's `result`; empty when the answer has none. |
| `GIBASM.Client.clientId` | string | The ID of the created client when the API's answer carries one; the same value as `id`. |
| `GIBASM.Client.response_status` | string | The API acknowledgment status. |

### gibasm-create-company

Creates a new ASM company under a client. **Affects license quota.** Requires `acknowledge_license_impact=true`.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `client_id` | Yes | The parent ASM client ID. |
| `root` | Yes | The root domain or asset string used to seed the attack surface. |
| `name` | Yes | The company display name. |
| `license_type` | No | The ASM license type to provision. Default: `asm`. Values: `asm`, `cspm`, `asm_cspm`, `3rd_party`, `attack surface management`, `third party risk management`. |
| `active_scan` | No | Whether active scanning is enabled at creation. Values: `true`, `false`. |
| `branch` | No | A comma-separated list of industry-segment branches. Sent as an empty list when omitted, which the API accepts. |
| `sub_as_root` | No | Whether `subAsRoot` is sent to ASM as true; `false` is sent when it is omitted. Leave it unset unless Group-IB advises otherwise. Values: `true`, `false`. |
| `acknowledge_license_impact` | Yes | Whether the license impact is acknowledged. Creating a company affects license quota. Set this to `true` explicitly to confirm. Values: `true`, `false`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Company.id` | string | The ID of the created company. |
| `GIBASM.Company.companyId` | string | The ID of the created company as the API answers it; the same value as `id`. |
| `GIBASM.Company.name` | string | The name of the created company. |
| `GIBASM.Company.domain` | string | The domain of the created company. |
| `GIBASM.Company.clientName` | string | The name of the client the company was created under. |
| `GIBASM.Company.response_status` | string | The API acknowledgment status. |

### gibasm-create-companies-bulk

Creates several ASM companies in one request. **Affects license quota.** Requires `acknowledge_license_impact=true`. Companies the API refused are listed separately; the others are created.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `companies` | Yes | The JSON array of companies to create, each with `client_id`, `root` and `name`, and optionally `license_type` (default `asm`), `active_scan`, `branch` (comma-separated) and `sub_as_root`. Example: `[{"client_id": "client-1", "root": "example.com", "name": "Example"}]`. |
| `acknowledge_license_impact` | Yes | Whether the license impact is acknowledged. Creating companies affects license quota. Set this to `true` explicitly to confirm. Values: `true`, `false`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.CompanyBulkCreate.status` | string | The API acknowledgment status. |
| `GIBASM.CompanyBulkCreate.count` | number | The number of companies created. |
| `GIBASM.CompanyBulkCreate.created.companyId` | string | The ID of a created company. |
| `GIBASM.CompanyBulkCreate.created.name` | string | The name of a created company. |
| `GIBASM.CompanyBulkCreate.created.domain` | string | The domain of a created company. |
| `GIBASM.CompanyBulkCreate.created.clientName` | string | The name of the client a created company belongs to. |
| `GIBASM.CompanyBulkCreate.errors.name` | string | The name of a company the API refused. |
| `GIBASM.CompanyBulkCreate.errors.error` | string | The reason the API refused it, for example a license limit on the client. |
| `GIBASM.CompanyBulkCreate.errors.root` | string | The root of a company the API refused. |
| `GIBASM.CompanyBulkCreate.errors.clientId` | string | The client of a company the API refused. |
| `GIBASM.CompanyBulkCreate.errors.status` | number | The HTTP status the API gave for that company. |

### gibasm-update-company

Updates an existing ASM company. **Affects license quota.** Requires `acknowledge_license_impact=true`. At least one field besides the ID is required.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The ASM company ID to update. |
| `name` | No | The new company name. |
| `branches` | No | The new industry branches, comma-separated. |
| `website` | No | The new website. |
| `root_indicator` | No | The new root indicator string. |
| `use_only_confirmed_assets` | No | Whether ASM scans only the company's confirmed assets and, as Group-IB documents the setting, counts only those toward the license; when `false`, it scans and counts new assets too. Values: `true`, `false`. |
| `use_auto_resolving_cloud_assets` | No | Whether ASM resolves cloud assets automatically. Values: `true`, `false`. |
| `acknowledge_license_impact` | Yes | Whether the license impact is acknowledged. Updating a company can change what the license counts. Set this to `true` explicitly to confirm. Values: `true`, `false`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Company.id` | string | The updated company ID. |
| `GIBASM.Company.response_status` | string | The API acknowledgment status. |

### gibasm-get-user-logs

Returns the portal sessions and actions of the API user in the given window. Sign-ins, sign-outs and portal actions such as creating a report are logged; API calls are not.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `date_from` | Yes | The start date (YYYY-MM-DD). An ISO 8601 timestamp counts as its UTC day. |
| `date_to` | No | The end date (YYYY-MM-DD). An ISO 8601 timestamp counts as its UTC day. Without it, ASM ends the window today. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.UserLog.timestamp` | date | The log entry timestamp. |
| `GIBASM.UserLog.action` | string | The recorded action, such as `log in` or `log out`. |
| `GIBASM.UserLog.reason` | string | The subject of the action. |
| `GIBASM.UserLog.value.x_real_ip` | string | The source address of the session; `[masked]` while **Mask account contacts** is enabled. |

### gibasm-create-user

Creates a new ASM user. **Affects license quota.** Requires `acknowledge_license_impact=true`.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `name` | Yes | The user display name. |
| `email` | Yes | The user email (also the login identifier). |
| `role` | Yes | The ASM role. Values: `admin`, `user`, `read only`. |
| `access_type` | Yes | Whether the user belongs to a client or to a partner. Values: `client`, `partner`. |
| `client_id` | No | The client the user is created under. Required for the `client` access type. |
| `partner_id` | No | The partner the user is created under. Required for the `partner` access type. |
| `acknowledge_license_impact` | Yes | Whether the license impact is acknowledged. Creating a user affects license quota. Set to `true` to confirm. Values: `true`, `false`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.User.id` | string | The ID of the created user, taken from `userId` of the API's `result`; empty when the answer has none. |
| `GIBASM.User.userId` | string | The ID of the created user when the API's answer carries one; the same value as `id`. |
| `GIBASM.User.clientId` | string | The ID of the client the user was created under, when the API's answer carries one. |
| `GIBASM.User.response_status` | string | The API acknowledgment status. |

### gibasm-list-issues

Lists ASM issues for one or more companies. All filters map 1:1 to the `/api/v1/issues/updated` request body and run server-side.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. Accepts a comma-separated list; one request is made per company. |
| `date_from` | No | The start of the window (YYYY-MM-DD or an ISO 8601 timestamp). The window filters on the time a record was last seen; without `date_from`, the API reads the last 30 days. Repeat it beside `seq_update` on every page. |
| `date_to` | No | The end of the window (YYYY-MM-DD or an ISO 8601 timestamp). Repeat it beside `seq_update` on every page. |
| `count` | No | The page size requested from the API, 1 or greater; a value above **API page size ceiling** is reduced to it. Default: `100`. |
| `seq_update` | No | The cursor of the next page, taken from `GIBASM.Paging.seqUpdate` of the previous call. Pages run from the newest record backward inside the window, so repeat the same `date_from` and `date_to` beside it. It belongs to one company, so pass a single `company_id` with it. |
| `status` | No | A comma-separated list of statuses (`detected, under review, solved, ignored, false positive`). |
| `severity` | No | A comma-separated list of severities. The API enum is `crit, high, medium, low`. |
| `category` | No | A comma-separated list of ASM categories: SSL/TLS Security, Vulnerabilities, Leaked Credentials, Network Security, DNS & Domains, Darkweb mentions, Malware Security, Email Security. The case does not matter; any other value is refused. |
| `test_name` | No | A comma-separated list of ASM check names (`testName[]`). |
| `filter_string` | No | The server-side filter passed as `filterString`: a case-insensitive substring match on the issue's asset, reason and type, not on its additional info. A value also matches inside longer values: `203.0.113.1` matches `203.0.113.10` as well. |
| `manual_review` | No | Whether to return only issues that need manual review. Values: `true`, `false`. |
| `active_scan` | No | Whether to return only active-scan issues. Values: `true`, `false`. |
| `manual_severity` | No | Whether to return only issues with analyst-overridden severity. Values: `true`, `false`. |
| `cloud_issue` | No | Whether to return only cloud issues. Values: `true`, `false`. |
| `exceeded_asset` | No | Whether to return only issues on assets beyond the licensed surface limit. Values: `true`, `false`. |
| `asset_discovered` | No | A comma-separated list of asset discovery sources (`auto, enrich, manual, cloud, integration`). |
| `asset_status` | No | A comma-separated list of asset statuses (`new, false, confirmed`). |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Issue.id` | string | The issue ID. |
| `GIBASM.Issue.short_id` | string | The first eight characters of the issue ID, which the built-in incident name ends with: `a1b2c3d4` of `a1b2c3d4e5f60718293a4b5c6d7e8f90`. |
| `GIBASM.Issue.title` | string | The rendered incident title, following **Issue incident name template**. |
| `GIBASM.Issue.occurred` | date | The timestamp the incident is dated by. |
| `GIBASM.Issue.description` | string | The issue reason, falling back to the long description. |
| `GIBASM.Issue.status` | string | The issue status. |
| `GIBASM.Issue.severity_label` | string | The severity of the issue as a bare token, `low`, `medium`, `high` or `critical`. |
| `GIBASM.Issue.severity_xsoar` | number | The Cortex incident severity (0..4). |
| `GIBASM.Issue.score` | number | The score ASM gives the finding, on a vulnerability issue. |
| `GIBASM.Issue.category` | string | The issue category. |
| `GIBASM.Issue.type` | string | The issue type (the ASM check that produced it). |
| `GIBASM.Issue.asset` | string | The affected asset. |
| `GIBASM.Issue.asset_id` | string | The affected asset ID. |
| `GIBASM.Issue.company_id` | string | The owning company ID. |
| `GIBASM.Issue.company_name` | string | The owning company name. |
| `GIBASM.Issue.first_seen` | date | The first-seen timestamp. |
| `GIBASM.Issue.last_seen` | date | The last-seen timestamp. |
| `GIBASM.Issue.scanner_first_seen` | date | The first scanner observation of the underlying finding. |
| `GIBASM.Issue.scanner_last_seen` | date | The last scanner observation of the underlying finding. |
| `GIBASM.Issue.ports` | string | The ports the finding was observed on. |
| `GIBASM.Issue.port_text` | string | The ports as an incident name shows them, in numeric order and joined with commas; empty without a port. |
| `GIBASM.Issue.cves` | string | The CVE IDs of a vulnerability issue, as `CVE-YYYY-NNNN`. |
| `GIBASM.Issue.mitre` | string | The MITRE ATT&CK techniques rendered as `Txxxx - Name`. |
| `GIBASM.Issue.cve_id` | string | The CVE IDs of a vulnerability issue joined with commas, in sorted order. |
| `GIBASM.Issue.cve_label` | string | The CVE IDs as the built-in incident name shows them, up to three in sorted order and a count of the rest, for example `CVE-2099-1001, CVE-2099-1002, CVE-2099-1003 +17`. |
| `GIBASM.Issue.headline` | string | The wording of the finding in the built-in incident name: the type with the CVEs of a vulnerability issue and its port when the record names one (`CVE vulnerability - CVE-2099-1101 on port 80`), otherwise the first sentence of the reason ASM gives (of its long description when it gives no reason), cut at 90 characters (`Server uses old protocol: TLS1.1 on port 8443`), or the type alone without either. |
| `GIBASM.Issue.vulnerable_product` | string | The software and version a vulnerability issue was found in. |
| `GIBASM.Issue.mitre_technique_ids` | string | The IDs of the MITRE ATT&CK techniques of the issue. |
| `GIBASM.Issue.mitre_technique_names` | string | The names of the MITRE ATT&CK techniques of the issue. |
| `GIBASM.Issue.asset_domains` | string | The asset when it is a domain name. The services the credential rows of a leaked-credential issue name are in `leak_domains`. |
| `GIBASM.Issue.asset_ips` | string | The asset when it is an IP address. |
| `GIBASM.Issue.summary` | string | The plain-text summary of the issue: why it was raised, the check behind it and its main attributes. A fetched incident shows it as its details. |
| `GIBASM.Issue.graph_path.name` | string | The node value on the attribution path. |
| `GIBASM.Issue.graph_path.type` | string | The node type on the attribution path. |
| `GIBASM.Issue.ioc_ips` | string | The IPs and IP ranges extracted from the attribution path. |
| `GIBASM.Issue.ioc_domains` | string | The domains extracted from the attribution path. |
| `GIBASM.Issue.ioc_certificates` | string | The certificate hashes extracted from the attribution path. |
| `GIBASM.Issue.leak_type` | string | The leak source types of a leaked-credential issue, sorted and joined with commas. |
| `GIBASM.Issue.leak_name` | string | The breach or dump a leaked-credential issue comes from. |
| `GIBASM.Issue.count` | number | The number of credential rows on a leaked-credential issue. |
| `GIBASM.Issue.leaks_not_copied` | number | The number of credential rows of a leaked-credential issue that **Maximum credential rows per record** left out of `leaks`, the raw evidence and the raw response; 0 when they hold every row the disclosure mode copies. |
| `GIBASM.Issue.leaks.domain` | string | The service a leaked credential row was for. |
| `GIBASM.Issue.leaks.login` | string | The login of a leaked credential row. Absent under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Issue.leaks.password` | string | The password of a leaked credential row as ASM masks it at the source under the `full` disclosure mode, and its signature, such as `<pwd:len=8,stars=6>`, under `signature`. Absent under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Issue.leaks.date` | string | The date the credential row was observed. |
| `GIBASM.Issue.leak_logins` | string | The accounts named by any credential row, including the rows that the instance's `Maximum credential rows per record` setting leaves out of `leaks`. Empty under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Issue.leak_domains` | string | The services named by any credential row, including the rows that the instance's `Maximum credential rows per record` setting leaves out of `leaks`. Empty under the `omit` disclosure mode. |
| `GIBASM.Issue.portal_link` | string | The direct link to the issue in the ASM portal. |
| `GIBASM.Issue.detected` | date | The detection timestamp - the issue's first-seen time, or its last-seen time when the record carries none; never the scanner's first observation. |
| `GIBASM.Issue.reason` | string | The reason ASM raised the issue - the specific finding. |
| `GIBASM.Issue.context` | string | The generic explanation of the check behind the issue. |
| `GIBASM.Issue.asset_discovered` | string | The discovery source of the affected asset (`auto`, `enrich`, `manual`, `cloud`, `integration`). |
| `GIBASM.Issue.asset_status` | string | The confirmation status of the affected asset (`new`, `false`, `confirmed`). |
| `GIBASM.Issue.company_website` | string | The owning company website. |
| `GIBASM.Issue.manual_review` | boolean | Whether the request filtered on issues that need manual review; empty when it did not. |
| `GIBASM.Issue.active_scan` | boolean | Whether the request filtered on issues found by an active scan; empty when it did not. |
| `GIBASM.Issue.manual_severity` | boolean | Whether the request filtered on issues whose severity an analyst set by hand; empty when it did not. |
| `GIBASM.Issue.cloud_issue` | boolean | Whether the asset of the issue has cloud details or the request filtered on cloud issues; empty when neither holds. |
| `GIBASM.Issue.cloud_info` | unknown | The cloud provider details of the affected asset, as served. |
| `GIBASM.Issue.leaks.leak_name` | string | The breach or dump the credential row comes from. |
| `GIBASM.Issue.evidence` | string | The record as served, rendered as JSON, with any text longer than 65,536 characters cut. Empty unless `Include raw evidence in incidents` is on; credential rows follow the disclosure mode and **Maximum credential rows per record**. |
| `GIBASM.Issue.gibType` | string | The collection the record came from (`issues/updated`); the classifier routes on it. |
| `GIBASM.Issue.addition_info` | unknown | The type-dependent details of the issue as served, for example `Cve`, `Score`, `Software` and `Version` of a vulnerability. |
| `GIBASM.Issue.details.name` | string | The label of a type-dependent detail of the issue, for example `CVE`, `ASM score` or `Port`; a detail the integration has no label for keeps the name the API gives it. |
| `GIBASM.Issue.details.value` | string | The value of the detail as text; a list is joined with commas. |
| `GIBASM.Issue.mentions.datetime` | string | The time the darkweb post was published, as an ISO 8601 UTC timestamp. |
| `GIBASM.Issue.mentions.forum` | string | The forum or channel of the post. |
| `GIBASM.Issue.mentions.nickname` | string | The author of the post. |
| `GIBASM.Issue.mentions.topic` | string | The topic of the post. |
| `GIBASM.Issue.mentions.message` | string | The excerpt of the post on one line, at most 300 characters, around the first mention of the issue's asset, or the opening of the post when it does not name the asset. Untrusted text. |
| `GIBASM.Paging.collection` | string | The collection the page came from. |
| `GIBASM.Paging.company_id` | string | The company the page came from. |
| `GIBASM.Paging.seqUpdate` | number | The cursor to pass as `seq_update` on the next call, together with the same `date_from` and `date_to`. Pages run from the newest record backward. |
| `GIBASM.Paging.returned` | number | The records on this page. |
| `GIBASM.Paging.total` | number | The records matching the filters, as the server counts them. |

### gibasm-get-issue

Looks up a single ASM issue. The API has no endpoint that reads one issue by its ID, so the issue is searched for inside the requested window, page by page from the newest record backward. Same context shape as `gibasm-list-issues`. When the issue is not found, the command writes no context and reports the miss in the War Room; the raw response holds where the search stopped.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. Accepts a comma-separated list; the issue is searched in each company in turn, up to `max_pages` pages per company. |
| `issue_id` | Yes | The Group-IB ASM issue ID to look up. |
| `date_from` | No | The start of the window to search in (YYYY-MM-DD or an ISO 8601 timestamp). Without `date_from`, the API searches the last 30 days. |
| `date_to` | No | The end of the window to search in (YYYY-MM-DD or an ISO 8601 timestamp). |
| `count` | No | The page size requested from the API while searching for the issue, 1 or greater; a value above **API page size ceiling** is reduced to it. Default: `500`. |
| `seq_update` | No | The ASM `seqUpdate` cursor to start the search from. It belongs to one company, so pass a single `company_id` with it; the date window still applies beside it. |
| `max_pages` | No | The number of pages to read per company before giving up, 1 or greater. Default: `5`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Issue.id` | string | The issue ID. |
| `GIBASM.Issue.short_id` | string | The first eight characters of the issue ID, which the built-in incident name ends with: `a1b2c3d4` of `a1b2c3d4e5f60718293a4b5c6d7e8f90`. |
| `GIBASM.Issue.title` | string | The rendered incident title, following **Issue incident name template**. |
| `GIBASM.Issue.occurred` | date | The timestamp the incident is dated by. |
| `GIBASM.Issue.description` | string | The issue reason, falling back to the long description. |
| `GIBASM.Issue.status` | string | The issue status. |
| `GIBASM.Issue.severity_label` | string | The severity of the issue as a bare token, `low`, `medium`, `high` or `critical`. |
| `GIBASM.Issue.severity_xsoar` | number | The Cortex incident severity (0..4). |
| `GIBASM.Issue.score` | number | The score ASM gives the finding, on a vulnerability issue. |
| `GIBASM.Issue.category` | string | The issue category. |
| `GIBASM.Issue.type` | string | The issue type (the ASM check that produced it). |
| `GIBASM.Issue.asset` | string | The affected asset. |
| `GIBASM.Issue.asset_id` | string | The affected asset ID. |
| `GIBASM.Issue.company_id` | string | The owning company ID. |
| `GIBASM.Issue.company_name` | string | The owning company name. |
| `GIBASM.Issue.first_seen` | date | The first-seen timestamp. |
| `GIBASM.Issue.last_seen` | date | The last-seen timestamp. |
| `GIBASM.Issue.scanner_first_seen` | date | The first scanner observation of the underlying finding. |
| `GIBASM.Issue.scanner_last_seen` | date | The last scanner observation of the underlying finding. |
| `GIBASM.Issue.ports` | string | The ports the finding was observed on. |
| `GIBASM.Issue.port_text` | string | The ports as an incident name shows them, in numeric order and joined with commas; empty without a port. |
| `GIBASM.Issue.cves` | string | The CVE IDs of a vulnerability issue, as `CVE-YYYY-NNNN`. |
| `GIBASM.Issue.mitre` | string | The MITRE ATT&CK techniques rendered as `Txxxx - Name`. |
| `GIBASM.Issue.cve_id` | string | The CVE IDs of a vulnerability issue joined with commas, in sorted order. |
| `GIBASM.Issue.cve_label` | string | The CVE IDs as the built-in incident name shows them, up to three in sorted order and a count of the rest, for example `CVE-2099-1001, CVE-2099-1002, CVE-2099-1003 +17`. |
| `GIBASM.Issue.headline` | string | The wording of the finding in the built-in incident name: the type with the CVEs of a vulnerability issue and its port when the record names one (`CVE vulnerability - CVE-2099-1101 on port 80`), otherwise the first sentence of the reason ASM gives (of its long description when it gives no reason), cut at 90 characters (`Server uses old protocol: TLS1.1 on port 8443`), or the type alone without either. |
| `GIBASM.Issue.vulnerable_product` | string | The software and version a vulnerability issue was found in. |
| `GIBASM.Issue.mitre_technique_ids` | string | The IDs of the MITRE ATT&CK techniques of the issue. |
| `GIBASM.Issue.mitre_technique_names` | string | The names of the MITRE ATT&CK techniques of the issue. |
| `GIBASM.Issue.asset_domains` | string | The asset when it is a domain name. The services the credential rows of a leaked-credential issue name are in `leak_domains`. |
| `GIBASM.Issue.asset_ips` | string | The asset when it is an IP address. |
| `GIBASM.Issue.summary` | string | The plain-text summary of the issue: why it was raised, the check behind it and its main attributes. A fetched incident shows it as its details. |
| `GIBASM.Issue.graph_path.name` | string | The node value on the attribution path. |
| `GIBASM.Issue.graph_path.type` | string | The node type on the attribution path. |
| `GIBASM.Issue.ioc_ips` | string | The IPs and IP ranges extracted from the attribution path. |
| `GIBASM.Issue.ioc_domains` | string | The domains extracted from the attribution path. |
| `GIBASM.Issue.ioc_certificates` | string | The certificate hashes extracted from the attribution path. |
| `GIBASM.Issue.leak_type` | string | The leak source types of a leaked-credential issue, sorted and joined with commas. |
| `GIBASM.Issue.leak_name` | string | The breach or dump a leaked-credential issue comes from. |
| `GIBASM.Issue.count` | number | The number of credential rows on a leaked-credential issue. |
| `GIBASM.Issue.leaks_not_copied` | number | The number of credential rows of a leaked-credential issue that **Maximum credential rows per record** left out of `leaks`, the raw evidence and the raw response; 0 when they hold every row the disclosure mode copies. |
| `GIBASM.Issue.leaks.domain` | string | The service a leaked credential row was for. |
| `GIBASM.Issue.leaks.login` | string | The login of a leaked credential row. Absent under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Issue.leaks.password` | string | The password of a leaked credential row as ASM masks it at the source under the `full` disclosure mode, and its signature, such as `<pwd:len=8,stars=6>`, under `signature`. Absent under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Issue.leaks.date` | string | The date the credential row was observed. |
| `GIBASM.Issue.leak_logins` | string | The accounts named by any credential row, including the rows that the instance's `Maximum credential rows per record` setting leaves out of `leaks`. Empty under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Issue.leak_domains` | string | The services named by any credential row, including the rows that the instance's `Maximum credential rows per record` setting leaves out of `leaks`. Empty under the `omit` disclosure mode. |
| `GIBASM.Issue.portal_link` | string | The direct link to the issue in the ASM portal. |
| `GIBASM.Issue.detected` | date | The detection timestamp - the issue's first-seen time, or its last-seen time when the record carries none; never the scanner's first observation. |
| `GIBASM.Issue.reason` | string | The reason ASM raised the issue - the specific finding. |
| `GIBASM.Issue.context` | string | The generic explanation of the check behind the issue. |
| `GIBASM.Issue.asset_discovered` | string | The discovery source of the affected asset (`auto`, `enrich`, `manual`, `cloud`, `integration`). |
| `GIBASM.Issue.asset_status` | string | The confirmation status of the affected asset (`new`, `false`, `confirmed`). |
| `GIBASM.Issue.company_website` | string | The owning company website. |
| `GIBASM.Issue.manual_review` | boolean | The value is empty on this command, which does not filter on manual review. |
| `GIBASM.Issue.active_scan` | boolean | The value is empty on this command, which does not filter on active scans. |
| `GIBASM.Issue.manual_severity` | boolean | The value is empty on this command, which does not filter on a severity set by hand. |
| `GIBASM.Issue.cloud_issue` | boolean | Whether the asset of the issue has cloud details; empty when it has none. |
| `GIBASM.Issue.cloud_info` | unknown | The cloud provider details of the affected asset, as served. |
| `GIBASM.Issue.leaks.leak_name` | string | The breach or dump the credential row comes from. |
| `GIBASM.Issue.evidence` | string | The record as served, rendered as JSON, with any text longer than 65,536 characters cut. Empty unless `Include raw evidence in incidents` is on; credential rows follow the disclosure mode and **Maximum credential rows per record**. |
| `GIBASM.Issue.gibType` | string | The collection the record came from (`issues/updated`); the classifier routes on it. |
| `GIBASM.Issue.addition_info` | unknown | The type-dependent details of the issue as served, for example `Cve`, `Score`, `Software` and `Version` of a vulnerability. |
| `GIBASM.Issue.details.name` | string | The label of a type-dependent detail of the issue, for example `CVE`, `ASM score` or `Port`; a detail the integration has no label for keeps the name the API gives it. |
| `GIBASM.Issue.details.value` | string | The value of the detail as text; a list is joined with commas. |
| `GIBASM.Issue.mentions.datetime` | string | The time the darkweb post was published, as an ISO 8601 UTC timestamp. |
| `GIBASM.Issue.mentions.forum` | string | The forum or channel of the post. |
| `GIBASM.Issue.mentions.nickname` | string | The author of the post. |
| `GIBASM.Issue.mentions.topic` | string | The topic of the post. |
| `GIBASM.Issue.mentions.message` | string | The excerpt of the post on one line, at most 300 characters, around the first mention of the issue's asset, or the opening of the post when it does not name the asset. Untrusted text. |

### gibasm-get-issue-evidence

Fetches the supporting evidence rows for one ASM issue. The row shape depends on the issue type. The rows of a leaked-credential issue are its credentials and follow the instance's `Leaked credential rows` setting, and the WHOIS data of a DNS & Domains issue follows `Mask registrant data`.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `issue_id` | Yes | The Group-IB ASM issue ID. |
| `limit` | No | The maximum number of evidence rows to return, 1 or greater. A single row can be several megabytes. Default: `100`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.IssueEvidence.issue_id` | string | The ASM issue ID. |
| `GIBASM.IssueEvidence.category` | string | The issue category. |
| `GIBASM.IssueEvidence.test_name` | string | The ASM check that produced the issue. |
| `GIBASM.IssueEvidence.supported` | boolean | Whether the evidence endpoint serves this issue type. |
| `GIBASM.IssueEvidence.count` | number | The number of evidence rows the API returned. |
| `GIBASM.IssueEvidence.truncated` | boolean | Whether `limit` cut the rows. |
| `GIBASM.IssueEvidence.items` | unknown | The evidence rows returned by the API, with each text longer than 65,536 characters cut and a darkweb post shown as an excerpt of at most 300 characters; the raw response keeps the rows whole. When `Mask registrant data` selects `Issue evidence`, the WHOIS data of a DNS & Domains issue reads `[masked]` in both. The row shape depends on the issue type. |

### gibasm-get-issue-evidence-bulk

Fetches the supporting evidence rows for several ASM issues in one request. The bulk endpoint serves a fixed set of issue types; an issue it does not serve comes back with `supported` false and ASM's `reason`; fetch its rows with `gibasm-get-issue-evidence`. The rows of a Malware Security issue come without their first-seen and last-seen dates on this route; `gibasm-get-issue-evidence` returns them. Credential rows follow the instance's `Leaked credential rows` setting, and the War Room says how many rows of each issue it withheld; WHOIS data follows `Mask registrant data`.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `issue_ids` | Yes | A comma-separated list of ASM issue IDs. |
| `limit` | No | The maximum number of evidence rows to return per issue, 1 or greater. Default: `100`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.IssueEvidence.issue_id` | string | The ASM issue ID. |
| `GIBASM.IssueEvidence.category` | string | The issue category. |
| `GIBASM.IssueEvidence.test_name` | string | The ASM check that produced the issue. |
| `GIBASM.IssueEvidence.supported` | boolean | Whether the bulk endpoint serves this issue type. |
| `GIBASM.IssueEvidence.reason` | string | The reason the bulk endpoint did not serve the issue, in ASM's words; present only when ASM gave a reason. |
| `GIBASM.IssueEvidence.count` | number | The number of evidence rows the API returned. |
| `GIBASM.IssueEvidence.truncated` | boolean | Whether `limit` cut the rows. |
| `GIBASM.IssueEvidence.items` | unknown | The evidence rows returned by the API, with each text longer than 65,536 characters cut and a darkweb post shown as an excerpt of at most 300 characters; the raw response keeps the rows whole. When `Mask registrant data` selects `Issue evidence`, the WHOIS data of a DNS & Domains issue reads `[masked]` in both. The row shape depends on the issue type. |

### gibasm-change-issue-status

Changes the status of one or more ASM issues. Each issue goes to ASM in a request of its own, spaced by **Delay between API requests (seconds)**, and has a row of its own in the result, written, refused or failed; when no issue took the status, the rows come back as a warning entry, so the command does not fail and a playbook reads each `outcome`. The feed does not re-emit a changed issue; the next full re-walk picks the change up.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `issue_ids` | Yes | A comma-separated list of ASM issue IDs. Each goes to ASM in a request of its own. |
| `status` | Yes | The new status, in the lowercase form the filters use; the case does not matter. As the ASM user manual documents it, `ignored` also cancels later checks relating to that asset, not only the check behind this issue. Values: `detected`, `under review`, `solved`, `ignored`, `false positive`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.IssueStatusChange.id` | string | The ID of the issue the row is for. |
| `GIBASM.IssueStatusChange.status` | string | The status sent to ASM, in the title-cased form the API takes, for example `Under review`. |
| `GIBASM.IssueStatusChange.outcome` | string | The outcome: `written` when ASM accepted the change; `refused` when ASM answered that it does not apply it, with HTTP 400, 403 or 404, or HTTP 422 for an issue ID it does not know; `failed` for any other failure, such as a server error or a timeout. |
| `GIBASM.IssueStatusChange.reason` | string | The reason ASM refused the status, in its words where it gave any, or how the request failed; empty for `written`. After a server error, a timeout or a lost connection ASM may have applied the status, and the reason says so and asks to run the command again for that ID. |

### gibasm-add-issue-comment

Adds a free-text comment to an ASM issue. Use it to write the Cortex incident ID back to ASM for two-way traceability. The comment is visible in the portal only; the API cannot read, edit or delete it.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |
| `issue_id` | Yes | The ASM issue ID. |
| `body` | Yes | The comment body. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.IssueComment.issue_id` | string | The ASM issue ID the comment was posted to. |
| `GIBASM.IssueComment.company_id` | string | The owning company ID. |
| `GIBASM.IssueComment.response.status` | string | The API acknowledgment status. |

### gibasm-extract-issue-iocs

Returns the IPs, domains and certificates named on an ASM issue's attribution path, for a playbook to look up in the SOC's asset inventory. No reputation is asserted - these are the organization's own assets. The API has no endpoint that reads one issue by its ID, so the issue is searched for inside the requested window. When the path names no identifier, the War Room shows `Issue ISSUE_ID names no identifiers on its attribution path.` and the context holds `found` true with empty lists; an issue the search did not find has `found` false and empty lists.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID the issue belongs to. Accepts a comma-separated list; the issue is searched in each company in turn, up to `max_pages` pages per company. |
| `issue_id` | Yes | The Group-IB ASM issue ID. |
| `date_from` | No | The start of the window to search in (YYYY-MM-DD or an ISO 8601 timestamp). A value at or before the issue's first-seen time covers it; without `date_from`, the API searches the last 30 days. |
| `date_to` | No | The end of the window to search in (YYYY-MM-DD or an ISO 8601 timestamp). |
| `count` | No | The page size requested from the API while searching for the issue, 1 or greater; a value above **API page size ceiling** is reduced to it. Default: `500`. |
| `seq_update` | No | The ASM `seqUpdate` cursor to start the search from. It belongs to one company, so pass a single `company_id` with it; the date window still applies beside it. |
| `max_pages` | No | The number of pages to read per company before giving up, 1 or greater. Default: `5`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.IssueIOC.issue_id` | string | The ASM issue ID. |
| `GIBASM.IssueIOC.found` | boolean | Whether the issue was found in the window. |
| `GIBASM.IssueIOC.ips` | string | The IPs and IP ranges named on the issue's attribution path. |
| `GIBASM.IssueIOC.domains` | string | The domains named on the issue's attribution path. |
| `GIBASM.IssueIOC.certificates` | string | The certificate hashes named on the issue's attribution path. |

### gibasm-list-assets

Lists ASM assets for one or more companies with optional type, status, discovery and health filters.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. Accepts a comma-separated list; one request is made per company. |
| `date_from` | No | The start of the window (YYYY-MM-DD or an ISO 8601 timestamp). The window filters on the later of the asset's last-seen and last-scan times; without `date_from`, the API reads the last 30 days. Repeat it beside `seq_update` on every page. |
| `date_to` | No | The end of the window (YYYY-MM-DD or an ISO 8601 timestamp). Repeat it beside `seq_update` on every page. |
| `count` | No | The page size requested from the API, 1 or greater; a value above **API page size ceiling** is reduced to it. Default: `100`. |
| `seq_update` | No | The cursor of the next page, taken from `GIBASM.Paging.seqUpdate` of the previous call. Pages run from the newest record backward inside the window, so repeat the same `date_from` and `date_to` beside it. It belongs to one company, so pass a single `company_id` with it. |
| `type` | No | A comma-separated list of asset types (`domain, ssl, ip, ip_range, software, login_form, typosq`). `typosq` selects the look-alike domains: registered domains that resemble the company's own. Leave empty for the six inventory types, without the look-alike domains. |
| `status` | No | A comma-separated list of asset statuses (`new, false, confirmed`). |
| `discover` | No | A comma-separated list of discovery sources (`auto, enrich, manual, cloud, integration`). |
| `has_issues` | No | A comma-separated list of asset health values (`crit, high, medium, low, clean`); `clean` selects assets without findings. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Asset.id` | string | The asset ID. |
| `GIBASM.Asset.short_id` | string | The first eight characters of the asset ID, which the built-in incident name ends with. |
| `GIBASM.Asset.title` | string | The rendered incident title for the asset. |
| `GIBASM.Asset.occurred` | date | The timestamp the incident is dated by. |
| `GIBASM.Asset.asset` | string | The asset value (domain, IP, IP range, certificate hash, URL). |
| `GIBASM.Asset.type` | string | The asset type. |
| `GIBASM.Asset.status` | string | The asset confirmation status. |
| `GIBASM.Asset.has_issues` | boolean | Whether ASM has open findings on the asset. |
| `GIBASM.Asset.has_issues_label` | string | The raw health label returned by ASM. |
| `GIBASM.Asset.score` | number | The Group-IB attribution score of the asset. |
| `GIBASM.Asset.company_id` | string | The owning company ID. |
| `GIBASM.Asset.detection_date` | date | The time the asset was first attributed. |
| `GIBASM.Asset.last_seen` | date | The time the asset was last observed; on a look-alike domain, the time of the latest scan, which stamps every look-alike domain it covers. |
| `GIBASM.Asset.last_scan` | date | The time the asset was last scanned. |
| `GIBASM.Asset.discover_by` | string | The discovery source (auto, enrich, manual, cloud, integration). |
| `GIBASM.Asset.registrar` | string | The domain registrar. |
| `GIBASM.Asset.registration_date` | date | The domain registration date. |
| `GIBASM.Asset.expiration_date` | date | The domain expiration date. |
| `GIBASM.Asset.owner` | string | The registered owner; `[masked]` when it names someone and `Mask registrant data` selects `Own domains`. |
| `GIBASM.Asset.email` | string | The registration contact email; `[masked]` when it names someone and `Mask registrant data` selects `Own domains`. |
| `GIBASM.Asset.redirecting` | string | The `redirecting` value ASM reports for the asset. |
| `GIBASM.Asset.tags` | string | The tags attached to the asset. |
| `GIBASM.Asset.alert_tags` | string | The asset's tags as one comma-separated text; empty when the asset has none. |
| `GIBASM.Asset.graph_path.name` | string | The node value on the attribution path. |
| `GIBASM.Asset.graph_path.type` | string | The node type on the attribution path. |
| `GIBASM.Asset.certificate_common_name` | string | The common name of a certificate asset. |
| `GIBASM.Asset.certificate_issuer` | string | The issuer of a certificate asset. |
| `GIBASM.Asset.certificate_valid_from` | date | The start of a certificate asset's validity window. |
| `GIBASM.Asset.certificate_valid_till` | date | The end of a certificate asset's validity window. |
| `GIBASM.Asset.software_name` | string | The product name of an exposed software asset. |
| `GIBASM.Asset.software_version` | string | The version of an exposed software asset. |
| `GIBASM.Asset.software_type` | string | The product category of an exposed software asset. |
| `GIBASM.Asset.software_port` | string | The port the software asset was observed on. |
| `GIBASM.Asset.software_vulnerabilities` | string | The vulnerabilities Group-IB attributes to the software asset. |
| `GIBASM.Asset.cves` | string | The CVE IDs Group-IB attributes to a software asset, as `CVE-YYYY-NNNN`. |
| `GIBASM.Asset.asset_category` | string | The kind of asset, for example `Domain asset`, `Software asset` or `Look-alike domain`. |
| `GIBASM.Asset.asset_label` | string | The asset as the built-in incident name shows it, a certificate by its common name followed by its value, any other asset by its value. |
| `GIBASM.Asset.cve_id` | string | The CVE IDs Group-IB attributes to a software asset, joined with commas in sorted order. |
| `GIBASM.Asset.vulnerable_product` | string | The software and version of a software asset. |
| `GIBASM.Asset.asset_domains` | string | The asset when it is a domain name, including a look-alike domain, and the domain a login form is served on. |
| `GIBASM.Asset.asset_ips` | string | The asset when it is an IP address. |
| `GIBASM.Asset.summary` | string | The plain-text summary of the asset: what was discovered, its status and health, and the attributes of its type. A fetched incident shows it as its details. |
| `GIBASM.Asset.login_form_domain` | string | The domain hosting a login-form asset. |
| `GIBASM.Asset.login_form_software` | string | The software behind a login-form asset. |
| `GIBASM.Asset.is_cloud` | boolean | Whether the asset lives in a cloud provider. |
| `GIBASM.Asset.asn` | string | The autonomous system of an IP or IP-range asset. |
| `GIBASM.Asset.netname` | string | The network name of an IP or IP-range asset. |
| `GIBASM.Asset.location` | string | The geographic location of an IP or IP-range asset. |
| `GIBASM.Asset.ports` | string | The open ports observed on an IP or IP-range asset. |
| `GIBASM.Asset.shared_hosting` | boolean | Whether an IP asset sits on shared hosting. |
| `GIBASM.Asset.lookalike_domain` | string | The look-alike domain of a `typosq` asset; empty for the other asset types. |
| `GIBASM.Asset.typosquat_root_domain` | string | The company domain a look-alike domain imitates. |
| `GIBASM.Asset.typosquat_http_status` | number | The HTTP status the look-alike domain answered with; 0 when it did not answer. |
| `GIBASM.Asset.typosquat_redirect` | string | The address the look-alike domain redirects to. |
| `GIBASM.Asset.typosquat_mx` | string | The mail exchanger of the look-alike domain, when it can receive mail. |
| `GIBASM.Asset.typosquat_threats` | string | The threats ASM attributes to the look-alike domain. |
| `GIBASM.Asset.typosquat_owner` | string | The registrant of the look-alike domain; `[masked]` when it names someone and `Mask registrant data` selects `Look-alike domains`, as it does by default. |
| `GIBASM.Asset.ioc_certificates` | string | The certificate hashes on the asset's attribution path. |
| `GIBASM.Asset.portal_link` | string | The direct link to the asset in the ASM portal. |
| `GIBASM.Asset.severity_label` | string | The asset health as a severity token - `clean`, the level of the worst open finding (`low`, `medium`, `high` or `critical`), or `has issues` when the record names no level. |
| `GIBASM.Asset.severity_xsoar` | number | The Cortex incident severity (0..4), following the `Asset incident severity` setting, and for a look-alike domain the `Look-alike domain severity` setting. |
| `GIBASM.Asset.client_id` | string | The ID of the client the owning company belongs to. |
| `GIBASM.Asset.company_name` | string | The owning company name. |
| `GIBASM.Asset.company_website` | string | The owning company website. |
| `GIBASM.Asset.cloud_info` | unknown | The cloud provider details of the asset, as served. |
| `GIBASM.Asset.software_location` | string | The location where a software asset was found; empty on any other asset type. |
| `GIBASM.Asset.ioc_ips` | string | The IPs and IP ranges on the asset's attribution path. |
| `GIBASM.Asset.ioc_domains` | string | The domains on the asset's attribution path. |
| `GIBASM.Asset.evidence` | string | The record as served, rendered as JSON, with any text longer than 65,536 characters cut. Empty unless `Include raw evidence in incidents` is on; the registrant data `Mask registrant data` selects is masked. |
| `GIBASM.Asset.gibType` | string | The collection the record came from (`assets/updated`); the classifier routes on it. |
| `GIBASM.Paging.collection` | string | The collection the page came from. |
| `GIBASM.Paging.company_id` | string | The company the page came from. |
| `GIBASM.Paging.seqUpdate` | number | The cursor to pass as `seq_update` on the next call, together with the same `date_from` and `date_to`. Pages run from the newest record backward. |
| `GIBASM.Paging.returned` | number | The records on this page. |
| `GIBASM.Paging.total` | number | The records matching the filters, as the server counts them. |

### gibasm-get-company-assets

Returns the configured attack-surface scope of a company - the confirmed and excluded domains and IPs.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.CompanyScope.company_id` | string | The company ID. |
| `GIBASM.CompanyScope.name` | string | The company name as returned by the scope endpoint. |
| `GIBASM.CompanyScope.confirmed_domain` | string | The domains explicitly confirmed as in-scope. |
| `GIBASM.CompanyScope.excluded_domain` | string | The domains explicitly excluded from the surface. |
| `GIBASM.CompanyScope.confirmed_ip` | string | The IPs explicitly confirmed as in-scope. |
| `GIBASM.CompanyScope.excluded_ip` | string | The IPs explicitly excluded from the surface. |

### gibasm-change-asset-status

Changes the status of one or more ASM assets. Each asset goes to ASM in a request of its own, spaced by **Delay between API requests (seconds)**, and has a row of its own in the result, written, refused or failed; when no asset took the status, the rows come back as a warning entry, so the command does not fail and a playbook reads each `outcome`. The ASM license counts a domain or an IP address in status `new` or `confirmed`, and a company whose `use_only_confirmed_assets` is on counts only its confirmed assets, as Group-IB documents it. Setting `confirmed` therefore brings an excluded asset into the count in any company, and a `new` one in such a company; setting `new` brings an excluded asset into the count in a company that counts new assets. The command cannot read the asset's status or the company's setting first. A refusal that reads "You don't have an access to this asset" names the company's lists as the other way to the status; `use_company_lists` takes it for one domain or IP address asset. **Affects license quota.** Requires `acknowledge_license_impact=true` to set `new` or `confirmed`; `false`, which excludes the asset, needs none.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `asset_ids` | Yes | A comma-separated list of ASM asset IDs. Each goes to ASM in a request of its own. |
| `status` | Yes | The new asset status; the case does not matter. Values: `new`, `false`, `confirmed`. |
| `acknowledge_license_impact` | No | Whether the license impact is acknowledged. Set to `true` when `status` is `new` or `confirmed`: either can bring the asset into the license count, and the command cannot read the asset's status or the company's setting first. `confirmed` brings in an excluded asset in any company, and a `new` one in a company that counts only its confirmed assets; `new` brings in an excluded asset in a company that counts new assets. Not needed for `false`. Values: `true`, `false`. |
| `use_company_lists` | No | Whether to give one domain or IP address asset its status through the company's lists when ASM answers the status change with "You don't have an access to this asset". The command first reads the company's assets for the value and goes on only when ASM lists it under that asset ID, since a value that is not the asset's own would become a new asset of the company; otherwise the row stays `refused`. The asset's value is then added to the list that sets the status - the confirmed domains or IPs for `confirmed`, the excluded ones for `false` - as `gibasm-add-assets` does, and it stays on that list. Takes one ID in `asset_ids`; `company_id`, `asset` and `asset_type` are read only after ASM refused the status change, and a refusal that the lists cannot follow, for a missing argument, an asset of another type or the status `new`, says why in the row. Default: `false`. Values: `true`, `false`. |
| `company_id` | No | The Group-IB ASM company ID of the asset. Needed with `use_company_lists`. |
| `asset` | No | The asset's value, a domain or an IP address, as `GIBASM.Asset.asset` gives it. Needed with `use_company_lists`. |
| `asset_type` | No | The asset's type, as `GIBASM.Asset.type` gives it. Needed with `use_company_lists`; only `domain` and `ip` can go through the lists. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.AssetStatusChange.id` | string | The ID of the asset the row is for. |
| `GIBASM.AssetStatusChange.status` | string | The status sent to ASM, in lowercase. |
| `GIBASM.AssetStatusChange.outcome` | string | The outcome: `written` when ASM accepted the change; `refused` when ASM answered that it does not apply it, with HTTP 400, 403 or 404; `failed` for any other failure, such as a server error or a timeout. |
| `GIBASM.AssetStatusChange.reason` | string | The reason ASM refused the status, in its words where it gave any, or how the request failed; empty for `written`, unless `use_company_lists` set the status through a list, which the reason then says. After a server error, a timeout or a lost connection ASM may have applied the status, and the reason says so and asks to run the command again for that ID. |

### gibasm-add-assets

Adds domains and IPs to a Group-IB ASM company's confirmed or excluded list. A domain or IP that has no domain or IP address asset in ASM becomes a permanent one with the discovery source `manual`; one that has such an asset keeps it, and the list sets that asset's status, as Group-IB documents it. `gibasm-remove-assets` takes an entry off the list but deletes no asset. A confirmed domain or IP counts toward the ASM license, as a new one does unless the company counts only its confirmed assets; an excluded one does not. **Affects license quota.** Requires `acknowledge_license_impact=true` to confirm a domain or IP. Never add a look-alike domain to either list; ASM holds it as a look-alike domain, not as a domain asset, so the list creates a second, permanent asset of someone else's domain and leaves the look-alike domain as it is.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |
| `confirmed_domain` | No | A comma-separated list of domains to add as confirmed. |
| `excluded_domain` | No | A comma-separated list of domains to exclude. |
| `confirmed_ip` | No | A comma-separated list of IPs to add as confirmed. |
| `excluded_ip` | No | A comma-separated list of IPs to exclude. |
| `acknowledge_license_impact` | No | Whether the license impact is acknowledged. Set to `true` when `confirmed_domain` or `confirmed_ip` names an entry: a confirmed domain or IP becomes a permanent ASM asset that counts toward the license. Not needed to add excluded entries only. Values: `true`, `false`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.AssetMutation.company_id` | string | The company ID the mutation applied to. |
| `GIBASM.AssetMutation.operation` | string | The mutation performed (`add`). |
| `GIBASM.AssetMutation.response.status` | string | The API acknowledgment status. |

### gibasm-remove-assets

Removes domains and IPs from a Group-IB ASM company's confirmed or excluded list. The asset stays in ASM in status `new`, which the license counts unless the company counts only its confirmed assets; ASM has no endpoint that deletes an asset. **Affects license quota.** Requires `acknowledge_license_impact=true` to take a domain or IP off the excluded list.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |
| `confirmed_domain` | No | A comma-separated list of confirmed domains to remove. |
| `excluded_domain` | No | A comma-separated list of excluded domains to remove. |
| `confirmed_ip` | No | A comma-separated list of confirmed IPs to remove. |
| `excluded_ip` | No | A comma-separated list of excluded IPs to remove. |
| `acknowledge_license_impact` | No | Whether the license impact is acknowledged. Set to `true` when `excluded_domain` or `excluded_ip` names an entry: an excluded domain or IP taken off its list goes from status `false` back to `new`, which counts toward the license unless the company counts only its confirmed assets. Not needed to remove confirmed entries only, which adds nothing the license counts. Values: `true`, `false`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.AssetMutation.company_id` | string | The company ID the mutation applied to. |
| `GIBASM.AssetMutation.operation` | string | The mutation performed (`remove`). |
| `GIBASM.AssetMutation.response.status` | string | The API acknowledgment status. |

### gibasm-list-leaks

Lists the leaked-credential issues of one or more companies with their credential rows. The feed serves the same records `gibasm-list-issues` returns for the Leaked Credentials category, with a narrower filter set.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. Accepts a comma-separated list; one request is made per company. |
| `date_from` | No | The start of the window (YYYY-MM-DD or an ISO 8601 timestamp). The window filters on the time a record was last seen; without `date_from`, the API reads the last 30 days. Repeat it beside `seq_update` on every page. |
| `date_to` | No | The end of the window (YYYY-MM-DD or an ISO 8601 timestamp). Repeat it beside `seq_update` on every page. |
| `count` | No | The page size requested from the API, 1 or greater; a value above **API page size ceiling** is reduced to it. Default: `100`. |
| `seq_update` | No | The cursor of the next page, taken from `GIBASM.Paging.seqUpdate` of the previous call. Pages run from the newest record backward inside the window, so repeat the same `date_from` and `date_to` beside it. It belongs to one company, so pass a single `company_id` with it. |
| `status` | No | A comma-separated list of leak statuses (`detected, under review, solved, ignored, false positive`). |
| `leak_records` | No | The mode that withholds more of the credential rows than the instance's **Leaked credential rows** setting does, for this call only - `signature` writes each password as its length and the number of its masked characters, `redacted` drops the login and the password, `omit` keeps only the count. A mode that would disclose more than the setting is reduced to the setting's mode, and the War Room entry says so. Values: `full`, `signature`, `redacted`, `omit`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Leak.id` | string | The leak ID, the ID of the leaked-credential issue. |
| `GIBASM.Leak.short_id` | string | The first eight characters of the leak ID, which the built-in incident name ends with. |
| `GIBASM.Leak.title` | string | The rendered incident title for the leak. |
| `GIBASM.Leak.occurred` | date | The timestamp the incident is dated by. |
| `GIBASM.Leak.status` | string | The leak status. |
| `GIBASM.Leak.severity_label` | string | The severity of the leak as a bare token, `low`, `medium`, `high` or `critical`. |
| `GIBASM.Leak.severity_xsoar` | number | The Cortex incident severity (0..4). |
| `GIBASM.Leak.asset` | string | The affected asset. |
| `GIBASM.Leak.leak_type` | string | The leak source types, sorted and joined with commas. |
| `GIBASM.Leak.count` | number | The number of credential rows on the leak. |
| `GIBASM.Leak.leaks_not_copied` | number | The number of credential rows of the leak that **Maximum credential rows per record** left out of `leaks`, the raw evidence and the raw response; 0 when they hold every row the disclosure mode copies. |
| `GIBASM.Leak.count_text` | string | The credential rows as the built-in incident name counts them, `1 account` or `427 accounts`; empty when the record states no count. |
| `GIBASM.Leak.leaks.domain` | string | The service a leaked credential row was for. |
| `GIBASM.Leak.leaks.login` | string | The login of a leaked credential row. Absent under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Leak.leaks.password` | string | The password of a leaked credential row as ASM masks it at the source under the `full` disclosure mode, and its signature, such as `<pwd:len=8,stars=6>`, under `signature`. Absent under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Leak.leaks.date` | string | The date the credential row was observed. |
| `GIBASM.Leak.leak_logins` | string | The accounts named by any credential row, including the rows that the instance's `Maximum credential rows per record` setting leaves out of `leaks`. Empty under the `redacted` and `omit` disclosure modes. |
| `GIBASM.Leak.leak_domains` | string | The services named by any credential row, including the rows that the instance's `Maximum credential rows per record` setting leaves out of `leaks`. Empty under the `omit` disclosure mode. |
| `GIBASM.Leak.category` | string | The leak category. |
| `GIBASM.Leak.reason` | string | The reason ASM raised the leak. |
| `GIBASM.Leak.mitre` | string | The MITRE ATT&CK techniques rendered as `Txxxx - Name`. |
| `GIBASM.Leak.mitre_technique_ids` | string | The IDs of the MITRE ATT&CK techniques of the leak. |
| `GIBASM.Leak.mitre_technique_names` | string | The names of the MITRE ATT&CK techniques of the leak. |
| `GIBASM.Leak.asset_domains` | string | The asset when it is a domain name. The services the credential rows name are in `leak_domains`. |
| `GIBASM.Leak.asset_ips` | string | The asset when it is an IP address. |
| `GIBASM.Leak.summary` | string | The plain-text summary of the leak and its credential rows as **Leaked credential rows**, or a stricter `leak_records`, discloses them. A fetched incident shows it as its details. |
| `GIBASM.Leak.first_seen` | date | The first-seen timestamp. |
| `GIBASM.Leak.last_seen` | date | The last-seen timestamp. |
| `GIBASM.Leak.portal_link` | string | The direct link to the leak in the ASM portal. |
| `GIBASM.Leak.type` | string | The leak type (the ASM check that produced it). |
| `GIBASM.Leak.description` | string | The generic description of the check behind the leak. |
| `GIBASM.Leak.context` | string | The generic explanation of the check behind the leak. |
| `GIBASM.Leak.leak_name` | string | The breach or dump the leak comes from. |
| `GIBASM.Leak.leaks.leak_name` | string | The breach or dump the credential row comes from. |
| `GIBASM.Leak.asset_id` | string | The affected asset ID. |
| `GIBASM.Leak.asset_discovered` | string | The discovery source of the affected asset (`auto`, `enrich`, `manual`, `cloud`, `integration`). |
| `GIBASM.Leak.asset_status` | string | The confirmation status of the affected asset (`new`, `false`, `confirmed`). |
| `GIBASM.Leak.company_id` | string | The owning company ID. |
| `GIBASM.Leak.company_name` | string | The owning company name. |
| `GIBASM.Leak.company_website` | string | The owning company website. |
| `GIBASM.Leak.scanner_first_seen` | date | The first scanner observation of the underlying finding. |
| `GIBASM.Leak.leak_date` | string | The UTC day of the leak as `YYYY-MM-DD`, from the first scanner observation or, without one, the first-seen date of the record; empty without either. |
| `GIBASM.Leak.scanner_last_seen` | date | The last scanner observation of the underlying finding. |
| `GIBASM.Leak.graph_path.name` | string | The node value on the attribution path. |
| `GIBASM.Leak.graph_path.type` | string | The node type on the attribution path. |
| `GIBASM.Leak.ioc_ips` | string | The IPs and IP ranges on the leak's attribution path. |
| `GIBASM.Leak.ioc_domains` | string | The domains on the leak's attribution path. |
| `GIBASM.Leak.ioc_certificates` | string | The certificate hashes on the leak's attribution path. |
| `GIBASM.Leak.evidence` | string | The record as served, rendered as JSON, with any text longer than 65,536 characters cut. Empty unless `Include raw evidence in incidents` is on; credential rows follow the disclosure mode and **Maximum credential rows per record**. |
| `GIBASM.Leak.gibType` | string | The collection the record came from (`leaks/updated`); the classifier routes on it. |
| `GIBASM.Leak.addition_info` | unknown | The type-dependent details of the leak as served, for example `Leak Name` and `Count` of a massive leak. |
| `GIBASM.Paging.collection` | string | The collection the page came from. |
| `GIBASM.Paging.company_id` | string | The company the page came from. |
| `GIBASM.Paging.seqUpdate` | number | The cursor to pass as `seq_update` on the next call, together with the same `date_from` and `date_to`. Pages run from the newest record backward. |
| `GIBASM.Paging.returned` | number | The records on this page. |
| `GIBASM.Paging.total` | number | The records matching the filters, as the server counts them. |

### gibasm-get-dashboard-scores

Returns the ASM security score, its trend, issue counters and per-category scores for a company over a window. Counts are for the window, not the whole attack surface. Scores run from 0 to 10, the lower the worse. Feeds the **GIB ASM Security Score** widget of the pack dashboard.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |
| `date_from` | No | The start date (YYYY-MM-DD); an ISO 8601 timestamp counts as its UTC day. Omit for ASM's default window, the last 7 days. |
| `date_to` | No | The end date (YYYY-MM-DD); an ISO 8601 timestamp counts as its UTC day. Omit to count up to the time of the request, as ASM does by default, so that a call without dates counts the last 7 days and today; the score series (`graph`) still ends with yesterday's report. |
| `max_age` | No | The number of minutes for which the scores the instance kept for this company and window answer the call without asking ASM, counted from its last request for them, whether that request was answered, is still running or failed; a request that kept no outcome 45 seconds past its wait, because Cortex stopped its run, counts as failed. After a failure, a call that can wait at least twice as long as the failed request and at least a minute longer asks again. Without kept scores a call that `max_age` holds back fails and says when ASM is asked again. Past `max_age`, ASM is asked, and when it fails, the kept scores come back with the failure in `refresh_error`. Empty or 0 asks ASM on every call. The pack's score widget asks with 60. |
| `cache_only` | No | Whether to answer only from the scores the instance kept for this company and window, whatever their age, and never ask ASM. Fails when none are kept. Default: `false`. Values: `true`, `false`. |
| `timeout` | No | The time this call waits for ASM to answer, in seconds, 1 to 1800. Defaults to the instance's **Dashboard and report timeout (seconds)**. Cortex stops a command at its own timeout, so run the command with an `execution-timeout` above this value. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.DashboardScore.company_id` | string | The company ID. |
| `GIBASM.DashboardScore.current_score` | number | The overall score of the last report in the window; empty when the company has no report. |
| `GIBASM.DashboardScore.previous_score` | number | The previous score ASM reports beside the current one; it follows the end of the window, not its start. Empty when there is none. |
| `GIBASM.DashboardScore.score_change` | number | The current score minus the previous score; empty when there is none. |
| `GIBASM.DashboardScore.score_trend` | string | The trend direction from the change ASM reports (`improving`, `declining`, `stable`); empty when ASM reports no change figure. |
| `GIBASM.DashboardScore.counters.new_assets` | number | The assets first detected in the window, except software assets, look-alike domains and assets in status `false`. |
| `GIBASM.DashboardScore.counters.new_issues` | number | The newly detected issues in the window. |
| `GIBASM.DashboardScore.counters.resolved_issues` | number | The solved issues whose first-seen to last-seen span overlaps the window. |
| `GIBASM.DashboardScore.counters.ignored_issues` | number | The issues in status `ignored` in the window. |
| `GIBASM.DashboardScore.severity.critical` | number | The detected critical issues in the window. |
| `GIBASM.DashboardScore.severity.high` | number | The detected high-severity issues in the window. |
| `GIBASM.DashboardScore.severity.medium` | number | The detected medium-severity issues in the window. |
| `GIBASM.DashboardScore.severity.low` | number | The detected low-severity issues in the window. |
| `GIBASM.DashboardScore.categories` | unknown | The last score per ASM category. |
| `GIBASM.DashboardScore.lowest_scoring_category` | string | The category with the lowest last score, the one that needs the most attention; empty when no category has a score. |
| `GIBASM.DashboardScore.top_confirmed_assets` | unknown | The confirmed assets that carry issues, each with its issue count; the same for any window. |
| `GIBASM.DashboardScore.industry_score` | unknown | The industry benchmark score, when ASM reports one. |
| `GIBASM.DashboardScore.category_checks.name` | string | The ASM category. |
| `GIBASM.DashboardScore.category_checks.last_score` | number | The last score of the category. |
| `GIBASM.DashboardScore.category_checks.new` | unknown | The detected issues of the category first seen in the window, by severity (`crit`, `high`, `medium`, `low`). |
| `GIBASM.DashboardScore.category_checks.total` | unknown | The detected issues of the category whose first-seen to last-seen span overlaps the window, by severity (`crit`, `high`, `medium`, `low`). |
| `GIBASM.DashboardScore.graph` | unknown | The score time series, one point per report in the window. |
| `GIBASM.DashboardScore.retrieved_at` | date | The time ASM gave these scores (UTC). |
| `GIBASM.DashboardScore.from_cache` | boolean | Whether the scores are ones the instance kept from an earlier request (`max_age`, `cache_only`); false when ASM gave them to this call. |
| `GIBASM.DashboardScore.refresh_error` | string | The reason the last request to ASM failed, when kept scores are returned in place of a new answer; empty otherwise. |

### gibasm-refresh-dashboard-scores

Asks Group-IB ASM for the dashboard scores of several companies within a time budget, asking last for the companies ASM failed for, and keeps them for `gibasm-get-dashboard-scores` and the GIB ASM Security Score widget. On Cortex XSOAR, a recurring job that runs the Group-IB ASM - Refresh Security Scores playbook calls it, so the widget shows scores obtained outside the dashboard. Each request, the company list included, is paced by **Delay between API requests (seconds)**.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | No | The Group-IB ASM company IDs to refresh, 20 at most. Accepts a comma-separated list. Defaults to the active companies the instance reaches, the first by name, as many as `limit`; those are the companies the GIB ASM Security Score widget shows. |
| `limit` | No | The number of active companies to refresh when `company_id` is not set, the first by name, 1 to 20, as many as the instance keeps scores for. The score widget shows ten. Default: `10`. |
| `max_age` | No | The number of minutes within which a company whose last request was answered, is still running or failed is held rather than asked again; a request that kept no outcome 45 seconds past its wait counts as failed, and after a failure, a refresh that can wait at least twice as long as the failed request and at least a minute longer asks again. 0 asks for every company. A run holds a company the run before it asked less than `max_age` minutes earlier, and that run may have asked it at the end of its `time_budget`, so keep `max_age` at most the job's interval minus `time_budget`. Default: `50`. |
| `timeout` | No | The time each request waits for ASM to answer, in seconds, 1 to 1800, and never longer than the time budget leaves. Defaults to the instance's **Dashboard and report timeout (seconds)**. |
| `time_budget` | No | The number of seconds this run may spend, 60 to 86400. The companies never asked go first, then those whose last request was answered or is still running, then those whose last request failed, each oldest request first, so a company ASM failed for comes after the others in the next run. Once the budget leaves a request less than 30 seconds, each company still to ask is deferred, and the next run asks for that company before the companies this run asked, or, if its last request failed, before those that failed in this run. Cortex stops a command at its own timeout, so run the command with an `execution-timeout` at least a minute above the budget; the refresh playbook passes its ExecutionTimeout input. Default: `240`. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.DashboardScoreRefresh.company_id` | string | The company ID. |
| `GIBASM.DashboardScoreRefresh.company_name` | string | The company name, for a company the refresh discovered. |
| `GIBASM.DashboardScoreRefresh.outcome` | string | The outcome of the refresh for the company - `refreshed` (ASM answered), `failed` (ASM did not), `held` (its last request is younger than `max_age`) or `deferred` (the time budget was spent; the next run asks for it before the companies this run asked, or, if its last request failed, before those that failed in this run). |
| `GIBASM.DashboardScoreRefresh.retrieved_at` | date | The time ASM gave the scores the refresh obtained (UTC). |
| `GIBASM.DashboardScoreRefresh.reason` | string | The reason the company was not refreshed - the failure, or what held or deferred it - on one line without HTML tags, at most 500 characters. |

### gibasm-get-last-report

Returns the most recent ASM scan report for a company. The context holds the full API record; the declared outputs are a subset.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |
| `timeout` | No | The time this call waits for ASM to answer, in seconds, 1 to 1800. Defaults to the instance's **Dashboard and report timeout (seconds)**. Cortex stops a command at its own timeout, so run the command with an `execution-timeout` above this value. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Report.score` | number | The overall report score. |
| `GIBASM.Report.scanDate` | date | The time the scan behind the report ran. |
| `GIBASM.Report.rootIndicators` | string | The root indicators the surface was seeded from. |
| `GIBASM.Report.detailedList.type` | string | The check category. |
| `GIBASM.Report.detailedList.actual_score` | number | The score of the check category. |
| `GIBASM.Report.detailedList.critical` | number | The critical findings in the category. |
| `GIBASM.Report.detailedList.high` | number | The high-severity findings in the category. |
| `GIBASM.Report.detailedList.medium` | number | The medium-severity findings in the category. |
| `GIBASM.Report.detailedList.low` | number | The low-severity findings in the category. |
| `GIBASM.Report.id` | string | The report ID. |
| `GIBASM.Report.companyId` | string | The company the report belongs to. |
| `GIBASM.Report.detailedList.passed` | number | The passed checks in the category. |
| `GIBASM.Report.totalChecks.passed` | number | The passed checks across all categories. |
| `GIBASM.Report.totalChecks.critical` | number | The critical findings across all categories. |
| `GIBASM.Report.totalChecks.high` | number | The high-severity findings across all categories. |
| `GIBASM.Report.totalChecks.medium` | number | The medium-severity findings across all categories. |
| `GIBASM.Report.totalChecks.low` | number | The low-severity findings across all categories. |
| `GIBASM.Report.footprint.dom_count` | number | The domains scanned in the scan behind the report. |
| `GIBASM.Report.footprint.ip_count` | number | The IPs scanned in the scan behind the report. |
| `GIBASM.Report.footprint.ssl_count` | number | The certificates scanned in the scan behind the report. |
| `GIBASM.Report.graphIndicators` | string | The hosts, IPs and certificate hashes attributed to the company through the discovery graph. |
| `GIBASM.Report.additionalIndicators` | string | The attributed assets outside the discovery graph. |
| `GIBASM.Report.newGraph` | string | The graph indicators newly attributed in this report. |
| `GIBASM.Report.newAdditional` | string | The additional indicators newly attributed in this report. |
| `GIBASM.Report.errors.category` | string | The category of a finding in the report. |
| `GIBASM.Report.errors.type` | string | The ASM check behind the finding. |
| `GIBASM.Report.errors.status` | string | The severity label of the finding, for example `High severity`. |
| `GIBASM.Report.errors.reason` | string | The description of the finding. |
| `GIBASM.Report.errors.asset` | string | The asset the finding is on. |
| `GIBASM.Report.errors.value` | string | The value the check flagged; usually the asset. |
| `GIBASM.Report.errors.first_seen` | string | The time the finding was first seen, as served. |
| `GIBASM.Report.errors.last_seen` | string | The time the finding was last seen, as served. |
| `GIBASM.Report.errors.path.name` | string | The node value on the finding's attribution path. |
| `GIBASM.Report.errors.path.type` | string | The node type on the finding's attribution path. |
| `GIBASM.Report.errors.path.degree` | unknown | The node's `degree`, as served - an opaque value, not a distance. |
| `GIBASM.Report.errors.path.edge` | string | The relationship that links the node to its predecessor. |

### gibasm-get-short-report

Returns the list of available ASM reports for a company.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | Yes | The Group-IB ASM company ID. |
| `timeout` | No | The time this call waits for ASM to answer, in seconds, 1 to 1800. Defaults to the instance's **Dashboard and report timeout (seconds)**. Cortex stops a command at its own timeout, so run the command with an `execution-timeout` above this value. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Report.id` | string | The report ID, to be passed to `gibasm-get-report-by-id`. |
| `GIBASM.Report.timestamp` | date | The report timestamp (ISO 8601). |
| `GIBASM.Report.score` | number | The overall report score. |

### gibasm-get-report-by-id

Returns the full content of an ASM report by ID. The context holds the full API record; the declared outputs are a subset. The War Room shows the summary `gibasm-get-last-report` shows - the report ID, the score, the scan date, the root indicators and the checks by category - not the findings.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `report_id` | Yes | The ASM report ID. |
| `as_file` | No | Whether to return the report JSON as a War Room file instead of parsed context. The file entry is marked `IgnoreAutoExtract`, the key that asks the server not to extract indicators from it. Default: `false`. Values: `true`, `false`. |
| `timeout` | No | The time this call waits for ASM to answer, in seconds, 1 to 1800. Defaults to the instance's **Dashboard and report timeout (seconds)**. Cortex stops a command at its own timeout, so run the command with an `execution-timeout` above this value. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.Report.score` | number | The overall report score. |
| `GIBASM.Report.scanDate` | date | The time the scan behind the report ran. |
| `GIBASM.Report.detailedList.type` | string | The check category. |
| `GIBASM.Report.rootIndicators` | string | The root indicators the surface was seeded from. |
| `GIBASM.Report.detailedList.actual_score` | number | The score of the check category. |
| `GIBASM.Report.detailedList.critical` | number | The critical findings in the category. |
| `GIBASM.Report.detailedList.high` | number | The high-severity findings in the category. |
| `GIBASM.Report.detailedList.medium` | number | The medium-severity findings in the category. |
| `GIBASM.Report.detailedList.low` | number | The low-severity findings in the category. |
| `GIBASM.Report.id` | string | The report ID. |
| `GIBASM.Report.companyId` | string | The company the report belongs to. |
| `GIBASM.Report.detailedList.passed` | number | The passed checks in the category. |
| `GIBASM.Report.totalChecks.passed` | number | The passed checks across all categories. |
| `GIBASM.Report.totalChecks.critical` | number | The critical findings across all categories. |
| `GIBASM.Report.totalChecks.high` | number | The high-severity findings across all categories. |
| `GIBASM.Report.totalChecks.medium` | number | The medium-severity findings across all categories. |
| `GIBASM.Report.totalChecks.low` | number | The low-severity findings across all categories. |
| `GIBASM.Report.footprint.dom_count` | number | The domains scanned in the scan behind the report. |
| `GIBASM.Report.footprint.ip_count` | number | The IPs scanned in the scan behind the report. |
| `GIBASM.Report.footprint.ssl_count` | number | The certificates scanned in the scan behind the report. |
| `GIBASM.Report.graphIndicators` | string | The hosts, IPs and certificate hashes attributed to the company through the discovery graph. |
| `GIBASM.Report.additionalIndicators` | string | The attributed assets outside the discovery graph. |
| `GIBASM.Report.newGraph` | string | The graph indicators newly attributed in this report. |
| `GIBASM.Report.newAdditional` | string | The additional indicators newly attributed in this report. |
| `GIBASM.Report.errors.category` | string | The category of a finding in the report. |
| `GIBASM.Report.errors.type` | string | The ASM check behind the finding. |
| `GIBASM.Report.errors.status` | string | The severity label of the finding, for example `High severity`. |
| `GIBASM.Report.errors.reason` | string | The description of the finding. |
| `GIBASM.Report.errors.asset` | string | The asset the finding is on. |
| `GIBASM.Report.errors.value` | string | The value the check flagged; usually the asset. |
| `GIBASM.Report.errors.first_seen` | string | The time the finding was first seen, as served. |
| `GIBASM.Report.errors.last_seen` | string | The time the finding was last seen, as served. |
| `GIBASM.Report.errors.path.name` | string | The node value on the finding's attribution path. |
| `GIBASM.Report.errors.path.type` | string | The node type on the finding's attribution path. |
| `GIBASM.Report.errors.path.degree` | unknown | The node's `degree`, as served - an opaque value, not a distance. |
| `GIBASM.Report.errors.path.edge` | string | The relationship that links the node to its predecessor. |
| `GIBASM.Report.delivered_as` | string | The delivery form: `file` when the report was returned as an attachment. |
| `File.Name` | string | The name of the downloaded report file. |
| `File.EntryID` | string | The War Room entry ID of the downloaded report file. |

### gibasm-get-fetch-state

Shows where the instance's fetch stands for each company and collection - the newest feed instant read, the walk in progress with ASM's count, when the company's collection was last read, the incidents that read gave and why it failed - with what the fetch's last look at the pre-processing rule found and, when the last fetch failed as a whole, when and why. The state is the copy the last fetch left, so only an instance that fetches has one. The command adds the company names from ASM and shows the IDs alone when ASM does not list them.

#### Input

| Argument | Required | Description |
| --- | --- | --- |
| `company_id` | No | A comma-separated list of Group-IB ASM company IDs to show. Without it, every company of the last fetch is shown. |

#### Context Output

| Path | Type | Description |
| --- | --- | --- |
| `GIBASM.FetchState.company_id` | string | The Group-IB ASM company ID. |
| `GIBASM.FetchState.company_name` | string | The name of the company, when ASM lists it among the active companies. |
| `GIBASM.FetchState.collection` | string | The collection the row is for - `issues/updated`, `assets/updated` or `leaks/updated`. |
| `GIBASM.FetchState.watermark` | date | The newest feed instant a completed walk that asks with every filter has read; the next walk starts after it, or **Window overlap (minutes)** before it, unless a full re-walk is due. Empty until a walk has completed with a record. |
| `GIBASM.FetchState.walk` | string | The walk of the company's collection - `not started` before its first read, `in progress` while a walk spans several fetches, `complete` otherwise. |
| `GIBASM.FetchState.walk_from` | date | The start of the window the walk in progress reads. |
| `GIBASM.FetchState.walk_records_read` | number | The records the walk in progress has read, by ASM's count on its last page. |
| `GIBASM.FetchState.walk_records_total` | number | The records in the window of the walk in progress, by ASM's count on its last page. |
| `GIBASM.FetchState.walk_requests` | number | The pages the walk in progress has read. |
| `GIBASM.FetchState.last_full_walk` | date | The time the last full re-walk of the company's collection ended. |
| `GIBASM.FetchState.last_read` | date | The time a fetch last read the company's collection. |
| `GIBASM.FetchState.last_incidents` | number | The incidents that fetch gave for the company's collection. |
| `GIBASM.FetchState.last_failure` | string | The reason that fetch's read failed; empty when it did not. |

### gibasm-check-preprocessing-rule

Checks the pack's pre-processing rule `GIB ASM Rule All Types` as the connection test does, as the user who runs the command, and keeps the check for the fetch. Under `Pre-processing rule script` `Fill in` it selects `GIBASMIncidentUpdate` in a rule that has no script; under `Report` it fails while the rule has none. Under either it fails while the script runs as Limited User, which does not read incidents that carry roles. A fetch that cannot read the pre-processing rules goes on only after this command has checked the rule under the installed version of the pack. Run it in the War Room on the instance, as a user who may read the Pre-Process Rules settings. On an instance whose rule is not checked (`Off`, one alert per record, or Cortex XSIAM and Cortex Platform) it says so and checks nothing.

#### Input

No arguments.

#### Context Output

No context output.

<!-- command-reference:end -->
