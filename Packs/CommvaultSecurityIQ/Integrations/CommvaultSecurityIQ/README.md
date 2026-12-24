Commvault Cloud provides pre-built integrations, automation workflows, and playbooks to streamline operations, enhance threat intelligence integration, and gain actionable insights through advanced reporting and analytics.
This integration was integrated and tested with version 6.9.0 of CommvaultSecurityIQ.

## Configure Commvault Cloud in Cortex

   | **Parameter**| **Description**| **Required**|
   | ---| ---| ---|
   | Enable inbound forwarding| The inbound forwarding mode for Syslog or Webhook forwarding. Do not enable when Fetch incidents is enabled.| False|
   | Mapper (incoming)| The mapper used to map incoming incidents.| True|
   | Commvault Webservice Url| The URL of the Commvault web server.| True|
   | Commvault Access Token| The Commvault access token. It is renewed with the refresh token, so it is only used until the first renewal.| True|
   | Commvault Refresh Token| The refresh token that was issued together with the access token.| True|
   | Port mapping (&lt;port&gt; or &lt;host port&gt;:&lt;docker port&gt;)| The port mapping required for inbound Syslog or Webhook forwarding.| False|
   | Incident type| The type assigned to the created incidents.| False|
   | Fetch incidents| Whether to fetch incidents from the /Client/Anomaly API.| False|
   | Incidents Fetch Interval| The interval between incident fetches. Used only when Fetch incidents is enabled.| False|
   | Forwarding Rule| The rule to use for forwarding events. None for Fetch incidents mode, or Syslog or Webhook for inbound forwarding.| False|
   | First fetch timestamp (&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days)| The time range for the first fetch. Used only when Fetch incidents is enabled.| False|
   | Max events to fetch| The maximum number of incidents to create in each fetch. Used only when Fetch incidents is enabled.| False|
   | Webhook Listener Username| The username and password used to authenticate inbound webhook requests. Required when the Forwarding Rule is set to Webhook. Use `_header:&lt;HeaderName&gt;` as the username for custom-header API tokens.| False|

**Note:** Enable "Fetch incidents" for polling the `/Client/Anomaly` API. Incidents are created oldest first, up to "Max events to fetch" per run. Anomalies are tracked by their reference time (in seconds), so an anomaly that appears later with the same reference time as an already fetched one is not fetched.

**Note:** Enable "Inbound forwarding" only for Syslog or Webhook collection. Do not enable it with "Fetch incidents".

**Note:** Set Mapper (incoming) to "Commvault Suspicious File Activity Mapper".

**Note:** When using `Forwarding Rule = Webhook`, you must set **Webhook Listener Credentials** (username + password). The Commvault Cloud webhook sender must be configured to present these same credentials to Cortex using HTTP Basic Auth. To use a custom header API token instead of Basic Auth, set the username to `_header:<HeaderName>` (for example, `_header:X-Commvault-Token`) and put the token in the password field.

### Access token renewal

The integration renews the access token automatically with the refresh token, so you only enter both tokens once when you configure the instance.

- Each renewal replaces the previous tokens. The configured tokens stop working after the first renewal, and the new ones are stored by the integration.
- Do not run the same instance from two places at the same time, since a second renewal would fail with an outdated refresh token.
- To use different tokens, update both the access token and the refresh token in the instance configuration.
- Renew the tokens before the refresh token expires.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### commvault-security-set-disable-data-aging

***
Disables data aging on CS

#### Base Command

`commvault-security-set-disable-data-aging`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| CommvaultSecurityIQ.DisableDataAging | string | Status returned after calling disable data aging API |

### commvault-security-get-generate-token

***
Renews the access token using the refresh token.

#### Base Command

`commvault-security-get-generate-token`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| CommvaultSecurityIQ.GenerateToken | string | Status indicating whether the access token was renewed successfully or not |

### commvault-security-get-access-token-from-keyvault

***
Deprecated. Azure Key Vault is no longer supported. Use the commvault-security-get-generate-token command instead.

#### Base Command

`commvault-security-get-access-token-from-keyvault`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| CommvaultSecurityIQ.GetAccessToken | string | Status returned after getting the access token from KeyVault |

### commvault-security-set-disable-saml-provider

***
Disable SAML provider

#### Base Command

`commvault-security-set-disable-saml-provider`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| CommvaultSecurityIQ.DisableSaml | string | Status indicating whether successfully disabled SAML provider or not |

### commvault-security-get-copy-files-list-to-war-room

***
Copy the list of affected files list to war room

#### Base Command

`commvault-security-get-copy-files-list-to-war-room`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### commvault-security-set-disable-user

***
Disables user

#### Base Command

`commvault-security-set-disable-user`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| user_email | Email id of the user to be disabled. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| CommvaultSecurityIQ.DisableUser | string | Response indicating whether successfully disabled user or not. |

### commvault-security-set-cleanroom-add-vm-to-recovery-group

***
Add VM to Cleanroom

#### Base Command

`commvault-security-set-cleanroom-add-vm-to-recovery-group`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| vm_name | VM name. | Required |
| clean_recovery_point | Recovery point timestamp to which we add the VM. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| CommvaultSecurityIQ.AddEntityToCleanroom | string | Response indicating whether successfully added the VM to the recovery point or not. |
