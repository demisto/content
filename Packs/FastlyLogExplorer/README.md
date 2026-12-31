Fastly is a cloud edge platform and content delivery network (CDN) providing content delivery, security, and edge computing services.

## What does this pack do?

- Collects sampled request log records from the Fastly Log Explorer API into Cortex XSIAM, using the **Fastly Log Explorer** integration (fetch events).
- Retrieves log records on demand with the ***fastly-log-explorer-get-events*** command, for development and debugging.

**Note:** Fastly Log Explorer provides sampled logs and is not equivalent to Fastly Real-Time Log Streaming. Full Real-Time Log Streaming and Domain Verification support is a separate feature request.
