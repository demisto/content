## Overview

ANY.RUN TI Feed provides data on known indicators of compromise, including malicious IP addresses, URLs, domains, and file hashes.

## Prerequisites

Please contact your ANY.RUN account manager to get your API key.
> **Warning**
>
> Prefixed API keys and Basic Authentication for TI Feeds will not be supported in future releases.

## Configure ANY.RUN TI Feed in Cortex

1. Navigate to **Settings** > **Integrations** > **Servers & Services**.
2. Search for ANY.RUN.
3. Click **Add instance** to create and configure a new integration instance.
4. Insert ANY.RUN TI Feeds API key into the **Password** parameter.
5. Please use "ANY.RUN" as username.
6. Click **Test** to validate the URLs, token, and connection.

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Username | ANY.RUN | True |
| Password | ANY.RUN API key without the prefix. | True |
| Fetch indicators | Enable automatic indicator collection. | False |
| Modified after | The start date for the first fetch in `YYYY-MM-DD` format. | False |
| Enable Teamspace | The Teamspace configuration for this instance. When disabled, Team ID and Customer ID are ignored. | False |
| Team ID | The optional Teamspace team ID. When Teamspace is enabled, an empty field uses the server default. | False |
| Customer ID | The optional Teamspace customer ID. When Teamspace is enabled, an empty field uses the server default. | False |

### Teamspace

Teamspace keeps data separate for each team and customer. To use it, set **Enable Teamspace** to **Enabled** and enter a **Team ID**, a **Customer ID**, or both. Leave either field empty to use its server default. When Teamspace is disabled, the integration ignores both IDs.

## Commands

This integration fetches indicators automatically. To configure collection, enable **Fetch indicators** and set **Modified after** to the initial date in `YYYY-MM-DD` format. Subsequent fetches resume from the last saved timestamp.
