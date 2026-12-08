# Docker AI Governance

<~XSIAM>

## What does this pack do?

AI coding agents run with real credentials and real network access. Docker's policy enforcement point sits in front of that activity and records every governed action it evaluates: which agent asked, which developer owned it, what was requested, and whether policy allowed it.

This pack brings that audit stream into Cortex XSIAM. It models the Docker SBX Policy Enforcement Point `AuditRecord` schema into XDM.

Data normalization capabilities:

* Rules for parsing and modeling Docker AI Governance audit records that are ingested via the HTTP Log Collector into Cortex XSIAM.
  * The ingested logs can be queried in XQL Search using the *`docker_ai_gov_raw`* dataset.

## Supported log categories

| Category | Category Display Name |
|:---------|:----------------------|
| `AUDIT_CATEGORY_MANAGEMENT` | Session lifecycle and policy synchronization |
| `AUDIT_CATEGORY_EVALUATION` | Allow or deny policy decision |
| `AUDIT_CATEGORY_EXECUTION` | Outcome of a performed action |

Supported clients: Docker Sandbox (*`sbx`*) and MCP Enterprise Gateway (*`mcp`*).

***

## Data Collection

### Cortex XSIAM side - Custom - HTTP based Collector

1. Navigate to **Settings** -> **Data Sources** -> **Add Data Source**.
2. If you have already configured a **Custom - HTTP based Collector**, select the **3 dots**, and then select **+ Add New Instance**. If not, select **+ Add Data Source**, search for "http" and then select **Connect**.
3. Set the following values:

    | Parameter | Value |
    |:----------|:------|
    | `Name` | Docker AI Governance |
    | `Compression` | uncompressed |
    | `Log Format` | json |
    | `Vendor` | docker |
    | `Product` | ai_gov |

4. Creating a new HTTP Log Collector will allow you to generate a unique token, please save it since it will be used later.
5. Click the 3 dots sign next to the newly created instance and copy the API URL, it will also be used later.

The `Vendor` and `Product` values must match exactly, as the parsing rule targets the resulting *`docker_ai_gov_raw`* dataset.

For more information, see this [doc](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/configure-cortex-xsiam/cortex-xsiam-data-sources/vendor-specific-data-sources-and-connectors/http-log-collector/set-up-an-http-log-collector-to-receive-logs).

### Docker AI Governance side

Configure the Docker AI Governance audit exporter to forward `AuditRecord` events to the collector endpoint created above. Audit emission requires a supported Docker Sandbox version with organization governance enabled. Refer to the Docker AI Governance documentation for the exporter configuration applicable to your deployment.

The collector accepts newline-delimited JSON, one `AuditRecord` per line. Send records to:

```
POST https://api-<tenant_name>.xdr.<tenant_region>.paloaltonetworks.com/logs/v1/event
Authorization: <your_http_collector_api_token>
Content-Type: application/json
```

Where no native exporter is available, any HTTP log shipper can forward the records.

</~XSIAM>
