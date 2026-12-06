<~XSIAM>

## Overview

NVIDIA OpenShell is the open source runtime for running autonomous AI agents safely. Each agent runs in an isolated sandbox, and policy decides what it can reach on the network and what it can run. OpenShell was created by NVIDIA and is now a Cloud Native Computing Foundation (CNCF) project.

The OpenShell gateway manages sandboxes and authenticates callers, and a supervisor in each sandbox enforces policy. Both record what happens as security events in the Open Cybersecurity Schema Framework (OCSF v1.8.0).

With this pack, Cortex XSIAM ingests these events and maps them to the Cortex Data Model (XDM). Your SOC sees what each AI agent tried to reach, what policy allowed or blocked, and who changed it, next to your endpoint, cloud and network data.

## What you can investigate

- **Agent egress:** every outbound connection and HTTP request from a sandbox, with the destination, port and outcome.
- **Policy enforcement:** blocked attempts, with the matching rule and the deny reason.
- **Configuration changes:** policy and setting changes on sandboxes and gateways.
- **Access:** SSH sessions into sandboxes, gateway authentication and API calls.
- **Detection findings** raised by the sandbox supervisor.

## This pack includes

Data normalization capabilities:

- A modeling rule that maps NVIDIA OpenShell OCSF events, ingested via the HTTP Log Collector, to the Cortex Data Model (XDM).
  - The ingested NVIDIA OpenShell logs can be queried in XQL Search using the *`nvidia_openshell_raw`* dataset.

## Supported event classes

| OCSF class | Class name | Emitted by |
|:-----------|:-----------|:-----------|
| 4001 | Network Activity | Sandbox supervisor |
| 4002 | HTTP Activity | Sandbox supervisor |
| 4007 | SSH Activity | Sandbox supervisor |
| 2004 | Detection Finding | Sandbox supervisor |
| 5019 | Device Config State Change | Sandbox supervisor, gateway |
| 3002 | Authentication | Gateway |
| 6003 | API Activity | Gateway |
| 0 | Base Event | Sandbox supervisor |

***

## Data Collection

Every OpenShell event reaches Cortex XSIAM as one OCSF JSON object on the HTTP Log Collector. Choose one of these collection methods:

| Method | What it collects | What forwards it |
|:-------|:-----------------|:-----------------|
| [OTLP export (recommended)](#nvidia-openshell-side---otlp-export) | Gateway and sandbox supervisor events, from one gateway setting | An OpenTelemetry receiver that posts the log record body to the HTTP Log Collector |
| [Local JSON output](#nvidia-openshell-side---local-json-output) | Gateway events from a JSONL file, supervisor events from container stderr | A log shipper that reads the file and the container logs |

Both methods deliver the same event JSON, so the modeling rule applies to either. Use one method per gateway, or the same events are ingested twice.

### Cortex XSIAM side - Custom - HTTP based Collector

1. Navigate to **Settings** > **Data Sources** > **Add Data Source**.
2. If you have already configured a **Custom - HTTP based Collector**, select the **3 dots**, and then select **+ Add New Instance**. If not, select **+ Add Data Source**, search for "http" and then select **Connect**.
3. Set the following values:

    | Parameter     | Value                           |
    |:--------------|:--------------------------------|
    | `Name`        | NVIDIA OpenShell Logs           |
    | `Compression` | Select the desired compression. |
    | `Log Format`  | Select JSON.                    |
    | `Vendor`      | Enter nvidia.                   |
    | `Product`     | Enter openshell.                |

4. Save the generated token.
5. Select the **3 dots** next to the new instance and copy the API URL.

If you use your own forwarder, send each event as one JSON object per line, with an HTTP POST to the API URL and these headers:

- `Authorization: <token>`
- `Content-Type: application/json`

For more information, see [Set up an HTTP Log Collector to Receive Logs](https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM/Cortex-XSIAM-Administrator-Guide/Set-up-an-HTTP-Log-Collector-to-Receive-Logs).

### NVIDIA OpenShell side - OTLP export

With OTLP export, the gateway and every sandbox supervisor send their OCSF events as OpenTelemetry log records to a receiver. The receiver posts the body of each record, which is the OCSF event JSON, to the HTTP Log Collector.

![How NVIDIA OpenShell events flow into Cortex XSIAM with OTLP export](doc_files/NvidiaOpenshell_otlp_data_flow.png)

1. Set up the receiver. Run it where the gateway and every sandbox can reach it: on each OpenShell host, or on Kubernetes as a Deployment with a Service in the same cluster.

    For example, a [Fluent Bit](https://docs.fluentbit.io/manual/data-pipeline/inputs/opentelemetry) configuration. Replace `<API URL host>` and `<token>` with the values from the Cortex XSIAM steps above, and `<listen address>` with the address the receiver listens on (all interfaces, so the gateway and sandboxes can reach it):

    ```ini
    [SERVICE]
        Parsers_File  parsers-openshell.conf
        storage.path  /var/lib/fluent-bit/storage

    [INPUT]
        Name          opentelemetry
        Tag           openshell
        Listen        <listen address>
        Port          4318
        storage.type  filesystem

    [FILTER]
        Name      parser
        Match     openshell
        Key_Name  log
        Parser    ocsf_json

    [OUTPUT]
        Name           http
        Match          openshell
        Host           <API URL host>
        Port           443
        URI            /logs/v1/event
        Format         json_lines
        json_date_key  false
        tls            On
        Header         Authorization <token>
        Header         Content-Type application/json
        Retry_Limit    False
    ```

    `parsers-openshell.conf`:

    ```ini
    [PARSER]
        Name    ocsf_json
        Format  json
    ```

    The `storage` settings keep events on disk while Cortex XSIAM is unreachable.

2. In `gateway.toml`, give the gateway a unique name and enable OCSF log export to the receiver. Use a distinct name for each installation you collect from.

    ```toml
    [openshell.gateway]
    name = "<unique-gateway-name>"

    [openshell.gateway.otlp.ocsf]
    enabled  = true
    endpoint = "http://<receiver>:4318"
    protocol = "http/protobuf"
    ```

    On Kubernetes, set the same values in the OpenShell Helm chart values:

    ```yaml
    gatewayConfig:
      openshell.gateway:
        name: <unique-gateway-name>
      openshell.gateway.otlp.ocsf:
        enabled: true
        endpoint: http://<receiver-service>.<namespace>.svc.cluster.local:4318
        protocol: http/protobuf
    ```

    The shared supervisor topology (`supervisor_topology = "gateway"`) does not export sandbox events.

3. Restart the gateway (on Kubernetes, run `helm upgrade`), then recreate any existing sandboxes. Sandboxes export from the time they are created.

For more information, see the NVIDIA OpenShell [gateway configuration](https://github.com/ai-openshell/openshell/blob/main/docs/how-it-works/gateways/configuration.mdx) documentation.

### NVIDIA OpenShell side - Local JSON output

With local JSON output, the gateway writes its events to a JSONL file and each supervisor writes its events to stderr. A log shipper forwards both to the HTTP Log Collector. Collect both outputs for full coverage. Enabling one does not enable the other.

![How NVIDIA OpenShell events flow into Cortex XSIAM with local JSON output](doc_files/NvidiaOpenshell_data_flow.png)

#### Gateway events

Gateway events include authentication results, API authorization denials and gateway configuration changes.

1. In `gateway.toml`, give the gateway a unique name and enable the OCSF JSONL output. Use a distinct name for each installation you collect from.

    ```toml
    [openshell.gateway]
    name = "<unique-gateway-name>"

    [openshell.gateway.ocsf_log]
    path = "/var/log/openshell/gateway-ocsf.jsonl"
    rotation = "daily"
    max_files = 7
    ```

2. Restart the gateway to apply the change.
3. Configure the log shipper to read the JSONL file and forward each line to the HTTP Log Collector. The gateway creates the file with owner-only permissions, so grant the shipper read access to it. The shipper must follow rotated files. Give each gateway replica its own file path.

#### Sandbox supervisor events

Supervisor events include network, HTTP and SSH activity, policy enforcement decisions and detection findings for each sandbox.

1. Enable OCSF JSON output for all sandboxes:

    ```shell
    openshell settings set --global --key ocsf_json_enabled --value true --yes
    ```

    To enable it for a single sandbox instead, run `openshell settings set <sandbox-name> --key ocsf_json_enabled --value true`. A per-sandbox value is rejected while a global value is set. The setting applies on the next poll cycle and does not require a sandbox restart.

2. Each supervisor now writes lines in this format to stderr:

    ```text
    2026-10-07T23:21:19.000Z OCSF-JSON {"class_uid":4001,...}
    ```

3. Configure your container log collector (Docker, Podman or Kubernetes) to keep only lines that contain the `OCSF-JSON` token, and forward the JSON object that follows the token to the HTTP Log Collector. Drop the other lines, which are shorthand copies of the same events.

For more information, see the NVIDIA OpenShell [OCSF JSON Export](https://github.com/ai-openshell/openshell/blob/main/docs/observability/ocsf-json-export.mdx) documentation.

</~XSIAM>
