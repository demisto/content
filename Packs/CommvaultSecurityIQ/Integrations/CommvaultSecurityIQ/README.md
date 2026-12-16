Commvault Cloud provides pre-built integrations, automation workflows, and playbooks to streamline operations, enhance threat intelligence integration, and gain actionable insights through advanced reporting and analytics.
This integration was integrated and tested with version 6.9.0 of CommvaultSecurityIQ.

## Configure Commvault Cloud in Cortex

   | **Parameter**| **Required**|
   | ---| ---|
   | Enable inbound forwarding| False|
   | Mapper (incoming)| True|
   | Commvault Webservice Url| True|
   | Commvault Access Token| True|
   | Commvault Refresh Token| True|
   | Port mapping (&lt;port&gt; or &lt;host port&gt;:&lt;docker port&gt;)| False|
   | Incident type| False|
   | Fetch incidents| False|
   | Incidents Fetch Interval| False|
   | Forwarding Rule| False|
   | First fetch timestamp (&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days)| False|
   | Webhook Listener Username| False|

##### Note :- Enable "Fetch incidents" for polling the `/Client/Anomaly` API.

##### Note :- Enable "Inbound forwarding" only for Syslog or Webhook collection. Do not enable it with "Fetch incidents".

##### Note :- Set Mapper (incoming) to "Commvault Suspicious File Activity Mapper"

**Note:** When using `Forwarding Rule = Webhook`, you must set **Webhook Listener Credentials** (username + password). The Commvault Cloud webhook sender must be configured to present these same credentials to Cortex using HTTP Basic Auth. To use a custom header API token instead of Basic Auth, set the username to `_header:<HeaderName>` (for example, `_header:X-Commvault-Token`) and put the token in the password field.

## Commands

Outbound Commvault API requests use an access token that is renewed with the refresh token (`/V4/AccessToken/Renew`).
The configured access and refresh tokens are used for the first renewal. After each renewal, the new access token,
the new refresh token, and the earlier of the access token and refresh token expiry times are saved in the integration context.
The access token is renewed on the next outbound request when its saved expiry is missing or within one minute.
This also applies to API calls made by long-running Syslog and Webhook listeners; no background refresh runs while the listener is idle.
Renewal invalidates the previous tokens, so the configured tokens stop working after the first renewal.
To use different tokens, update both the access token and the refresh token in the instance configuration.
Renewal failures stop the outbound request. Renew the tokens before the refresh token expires.
Every renewal invalidates the previous tokens. If two executions of the same instance renew at the same time, the second one uses an outdated refresh token and fails. In that case, update both tokens in the instance configuration.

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
Generate Token

#### Base Command

`commvault-security-get-generate-token`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| CommvaultSecurityIQ.GenerateToken | string | Status indicating whether successfully generated access token or not |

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
