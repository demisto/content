Collects GitHub audit logs (organization or enterprise), and organization code scanning, secret scanning and Dependabot alerts for Cortex XSIAM.
This integration was integrated and tested with GitHub REST API version `2026-03-10`.

## Configure GitHub Event Collector in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL (e.g. 'https://api.github.com/orgs/XXXXX') |  | True |
| API Token |  | False |
| Fetch events |  | False |
| Event types | The alert event types require an organization Server URL. The event types to include parameter filters Audit logs only. | False |
| The maximum number of events per fetch per type | The effective limit per type is the lower of this value and 1000 / 500 / 300 / 200 when 1 / 2 / 3 / 4 event types are selected. | False |
| The event types to include | web - returns web \(non-Git\) events, git - returns Git events, all - returns both web and Git events. Applies to Audit logs only. | False |
| Events Fetch Interval |  | False |
| Use system proxy settings |  | False |
| Trust any certificate (not secure) |  | False |

## Permissions

Grant the token access for each event type you select. A token used for several event types needs the access of every row.

| Event type | User role | Classic token scope | Fine-grained token permission |
| --- | --- | --- | --- |
| Audit logs (organization URL) | Organization owner | `read:audit_log` | Organization **Administration**: Read |
| Audit logs (enterprise URL) | Enterprise admin | `read:audit_log` | Not supported; GitHub App tokens are not accepted either (use a classic token) |
| Code scanning alerts | Organization owner or security manager | `security_events` or `repo` (`public_repo` when all repositories are public) | Repository **Code scanning alerts**: Read |
| Secret scanning alerts | Organization administrator or security manager | `security_events` or `repo` (`public_repo` when all repositories are public) | Repository **Secret scanning alerts**: Read |
| Dependabot alerts | Organization owner or security manager | `security_events` or `repo` (`public_repo` when all repositories are public) | Repository **Dependabot alerts**: Read |

For the enterprise URL, IP disclosure and Git event retention guidance, see the integration help.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### github-get-events

***
Manual command to fetch events and display them. For an alert type with no fetch state yet, shows the first page of alerts (most recently updated first). This command does not save fetch state.

#### Base Command

`github-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| should_push_events | Set this argument to True in order to create events, otherwise the command will only display them. Possible values are: True, False. Default is False. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!github-get-events should_push_events=False```
