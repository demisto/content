Elasticsearch is the distributed search and analytics engine at the heart of the Elastic Stack and where the indexing, search, and analysis magic happens.
Elasticsearch offers speed and flexibility to handle data in a wide variety of use cases.

## What does this pack do?

This pack provides an integration with the Elasticsearch API and allows you to

- Query Elasticsearch instances using DSL, EQL and Lucene syntaxes.
- Search an index in Elasticsearch
- Index a document into an Elastisearch index.

In addition, you can fetch incidents with predefined query.

<~XSIAM>

## Data normalization

This pack includes rules for modeling Elasticsearch and Kibana audit events that are collected by the **Elasticsearch Event Collector** integration.
The ingested logs can be queried in XQL Search using the *`elasticsearch_elasticsearch_raw`* dataset.

### Supported log categories

| Category                                                                                                         | Category Display Name   |
|:-----------------------------------------------------------------------------------------------------------------|:------------------------|
| [Elasticsearch audit](https://www.elastic.co/guide/en/elasticsearch/reference/current/auditing-settings.html)    | Elasticsearch Audit     |
| [Kibana audit](https://www.elastic.co/guide/en/kibana/current/xpack-security-audit-logging.html)                 | Kibana Audit            |

### Elasticsearch side

1. Enable audit logging in Elasticsearch (`xpack.security.audit.enabled: true`) and in Kibana (`xpack.security.audit.enabled: true`).
2. Ship the audit logs to an Elasticsearch index, for example with Filebeat or Elastic Agent.

For more information, see [Enable audit logging](https://www.elastic.co/guide/en/elasticsearch/reference/current/enable-audit-logging.html).

### Cortex XSIAM side

1. Navigate to **Settings** > **Configuration** > **Data Collection** > **Automation & Feed Integrations**.
2. Search for **Elasticsearch Event Collector** and click **Add Instance**.
3. Set the **Server URL**, the authorization details and the **Index to fetch incidents from** (the audit index), and enable **Fetch events**.

</~XSIAM>
