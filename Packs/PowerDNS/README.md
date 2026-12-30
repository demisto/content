# PowerDNS

PowerDNS is an open-source DNS server suite that includes PowerDNS Authoritative Server, PowerDNS Recursor, and the dnsdist DNS load balancer.

<~XSIAM>

## What does this pack do?

This pack normalizes PowerDNS DNS message logs (protobuf logging) in Cortex XSIAM. It maps DNS queries and responses to the Cortex Data Model (XDM), so you can use them in XQL Search, correlation rules, analytics, and dashboards.

## This pack includes

Data normalization capabilities:

- A modeling rule that maps PowerDNS DNS message logs to XDM.
- You can query ingested PowerDNS logs in XQL Search with the *`powerdns_powerdns_raw`* dataset.

## Supported event types

The modeling rule uses the `type` field of the PowerDNS protobuf message to set the event type:

| `type` | XDM event type | Description |
|:-------|:---------------|:------------|
| 1 | DNS Query | Query received from a client. |
| 2 | DNS Response | Response sent to a client. |
| 3 | DNS Outgoing Query | Query sent by the Recursor to an authoritative server. |
| 4 | DNS Incoming Response | Response received by the Recursor from an authoritative server. |

## Normalized data

| Area | Mapped data |
|:-----|:------------|
| DNS question | Query name, class, and record type. |
| DNS answer | Response code, plus the type and value of the first resource record in the answer. |
| Network | Source and target IP address (IPv4 or IPv6), source and target port, bytes received. |
| Server | Server identity (observer name) and the nameserver name from message metadata. |
| Correlation | Message ID, query ID, and initial request ID, which link outgoing queries to the client query that triggered them. |
| Errors | Extended DNS Error (EDE) text or code, mapped to the event outcome reason. |

**Note:** Only the first resource record in each response is mapped to XDM. The full answer section remains available in the `response` field of the raw dataset.

## Data collection

<!-- TODO (PR author): Describe the real collection path. The steps below are an example only. Confirm or replace them. -->

### PowerDNS side

1. Turn on protobuf logging in PowerDNS Recursor:
   - For client queries and responses (types 1 and 2), configure `protobufServer`.
   - For outgoing queries and incoming responses (types 3 and 4), configure `outgoingProtobufServer`.

   For details, see the [PowerDNS Recursor protobuf logging documentation](https://doc.powerdns.com/recursor/lua-config/protobuf.html).
2. Send the protobuf stream to a forwarder that decodes it to JSON and forwards it to Cortex XSIAM.

### Cortex XSIAM side

<!-- TODO (PR author): Name the collector that is actually used (HTTP Log Collector, Broker VM, XDR Collector, and so on) and link to its setup page. -->

When you configure the collector, set these values:

| Parameter | Value |
|:----------|:------|
| Vendor | `powerdns` |
| Product | `powerdns` |

### Timestamp

<!-- TODO (PR author): State which field sets `_time`. The pack has no parsing rule, so `_time` is currently the ingestion time. -->

</~XSIAM>
