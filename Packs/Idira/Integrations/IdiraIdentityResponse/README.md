Use the Idira Identity Response integration to trigger response actions in the Idira Identity Security Platform as part of a detection-to-containment playbook. The integration supports identity (workforce) actions to lock, disable, or unlock a user, force a logout, expire a password, and remove a privileged role; Privilege Cloud account, session, and credential actions; and Secure Infrastructure Access (SIA) access-policy actions.
This integration was integrated and tested with version xx of IdiraIdentityResponse.

This is the default integration for this content pack when configured by the Data Onboarder in Cortex XSIAM.

## Configure Idira Identity Response in Cortex


| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Identity URL | The Idira Identity tenant FQDN used for OAuth2 authentication and Identity workforce actions \(for example, https://abc1234.id.cyberark.cloud\). | True |
| Client ID | The username of the service user, without the domain. The service user is configured as an OAuth confidential client and has system-administrator or user-management rights. | True |
| Client Secret | The service user password for OAuth2 client_credentials authentication. | True |
| Privilege Cloud URL | The Idira Privilege Cloud PVWA host \(for example, https://abc1234.privilegecloud.cyberark.cloud\). Required only for the account, session, and credential commands. | False |
| Secure Infrastructure Access (SIA) URL | The Idira Secure Infrastructure Access host \(for example, https://abc1234.dpa.cyberark.cloud\). Required only for the disable-access-policy and enable-access-policy commands. | False |
| Use system proxy settings | Whether to use the system proxy settings. | False |
| Trust any certificate (not secure) | Whether to trust any certificate \(not secure\). | False |
| Disable usage reporting | Whether to prevent the integration from sending usage events \(command executed, integration version\) to Palo Alto Networks. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### idira-identity-response-get-user-by-name

***
Resolves a username to its Idira Identity user unique ID. Run this command first, because the lock, disable, unlock, and force-logout actions target the user by unique ID, not by username.

#### Base Command

`idira-identity-response-get-user-by-name`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| username | The username of the cloud user to resolve. Format: username@suffix if a suffix is required, otherwise username. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.User.ID | String | The resolved user unique ID. | 
| IdiraIdentityResponse.User.Username | String | The username that was resolved. | 

### idira-identity-response-lock-user

***
Locks a user, blocking them from authenticating. To reverse this action, run the idira-identity-response-unlock-user command.

#### Base Command

`idira-identity-response-lock-user`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| user_id | The user unique ID (from idira-identity-response-get-user-by-name). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.UserState.ID | String | The user unique ID. | 
| IdiraIdentityResponse.UserState.State | String | The state the user was set to \(Locked\). | 
| IdiraIdentityResponse.UserState.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-disable-user

***
Disables a user, blocking them from authenticating. To reverse this action, run the idira-identity-response-unlock-user command.

#### Base Command

`idira-identity-response-disable-user`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| user_id | The user unique ID (from idira-identity-response-get-user-by-name). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.UserState.ID | String | The user unique ID. | 
| IdiraIdentityResponse.UserState.State | String | The state the user was set to \(Disabled\). | 
| IdiraIdentityResponse.UserState.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-unlock-user

***
Reverses a lock or disable action by setting the user state back to None, restoring the user's ability to authenticate.

#### Base Command

`idira-identity-response-unlock-user`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| user_id | The user unique ID (from idira-identity-response-get-user-by-name). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.UserState.ID | String | The user unique ID. | 
| IdiraIdentityResponse.UserState.State | String | The state the user was set to \(None\). | 
| IdiraIdentityResponse.UserState.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-force-logout

***
Ends all of the user's active sessions and cookies, forcing them to sign in again.

#### Base Command

`idira-identity-response-force-logout`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| user_id | The user unique ID (from idira-identity-response-get-user-by-name). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.ForceLogout.ID | String | The user unique ID. | 
| IdiraIdentityResponse.ForceLogout.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-remove-role

***
Strips standing privilege by removing one or more users from a role. To reverse this action, re-add the user to the role.

#### Base Command

`idira-identity-response-remove-role`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| role_id | The unique ID of the role. | Required | 
| user_ids | Comma-separated list of user unique IDs (or usernames) to remove from the role. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.RoleRemoval.RoleId | String | The role unique ID. | 
| IdiraIdentityResponse.RoleRemoval.Users | Unknown | The user IDs removed from the role. | 
| IdiraIdentityResponse.RoleRemoval.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-expire-password

***
Requires the user to set a new password at their next login.

#### Base Command

`idira-identity-response-expire-password`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| username | The username of the cloud user. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.PasswordExpiry.Name | String | The username. | 
| IdiraIdentityResponse.PasswordExpiry.ForcePasswordChangeNext | Boolean | Whether the user must change the password at next login. | 
| IdiraIdentityResponse.PasswordExpiry.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-get-account

***
Resolves privileged accounts to their internal account IDs (Idira Privilege Cloud). Run this command first, because the rotate and verify actions target the account by internal ID. Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-get-account`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| search | The keywords to search for (for example, the account name or address). | Optional | 
| search_type | The search mode. Possible values are: contains, startswith. Default is contains. | Optional | 
| safe_name | The Safe to filter the results by. | Optional | 
| limit | The maximum number of accounts to return. The maximum value is 1000. Default is 50. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.Account.id | String | The internal account ID. | 
| IdiraIdentityResponse.Account.name | String | The account object name. | 
| IdiraIdentityResponse.Account.userName | String | The account username. | 
| IdiraIdentityResponse.Account.safeName | String | The Safe the account belongs to. | 
| IdiraIdentityResponse.Account.platformId | String | The platform of the account. | 
| IdiraIdentityResponse.Account.address | String | The machine address of the account. | 
| IdiraIdentityResponse.Account.secretType | String | The secret type of the account. | 

### idira-identity-response-get-account-details

***
Fetches the details of a single privileged account by its internal ID (Idira Privilege Cloud). Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-get-account-details`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_id | The internal account ID (from idira-identity-response-get-account). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.Account.id | String | The internal account ID. | 
| IdiraIdentityResponse.Account.name | String | The account object name. | 
| IdiraIdentityResponse.Account.userName | String | The account username. | 
| IdiraIdentityResponse.Account.safeName | String | The Safe the account belongs to. | 
| IdiraIdentityResponse.Account.platformId | String | The platform of the account. | 
| IdiraIdentityResponse.Account.address | String | The machine address of the account. | 
| IdiraIdentityResponse.Account.secretType | String | The secret type of the account. | 

### idira-identity-response-list-sessions

***
Lists active privileged sessions (Idira Privilege Cloud) to resolve a SessionGuid. Check the CanTerminate and CanSuspend flags before acting. Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-list-sessions`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| search | The keywords to search for (for example, the username). | Optional | 
| safe | The Safe to filter the results by. | Optional | 
| limit | The maximum number of sessions to return. Default is 25. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.Session.SessionGuid | String | The session GUID. Use this value, not the numeric SessionID, to terminate or suspend the session. | 
| IdiraIdentityResponse.Session.User | String | The user of the session. | 
| IdiraIdentityResponse.Session.AccountUsername | String | The account username used in the session. | 
| IdiraIdentityResponse.Session.AccountAddress | String | The account address used in the session. | 
| IdiraIdentityResponse.Session.RemoteMachine | String | The remote machine of the session. | 
| IdiraIdentityResponse.Session.Protocol | String | The session protocol. | 
| IdiraIdentityResponse.Session.RiskScore | Number | The risk score of the session. | 
| IdiraIdentityResponse.Session.CanTerminate | Boolean | Whether the session can be terminated. | 
| IdiraIdentityResponse.Session.CanSuspend | Boolean | Whether the session can be suspended. | 
| IdiraIdentityResponse.Session.CanMonitor | Boolean | Whether the session can be monitored. | 

### idira-identity-response-terminate-session

***
Terminates a live privileged session by GUID (Idira Privilege Cloud). Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-terminate-session`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| session_guid | The session GUID (from idira-identity-response-list-sessions). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.SessionAction.SessionGuid | String | The session GUID. | 
| IdiraIdentityResponse.SessionAction.Action | String | The action performed \(Terminate\). | 
| IdiraIdentityResponse.SessionAction.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-suspend-session

***
Suspends a live privileged session by GUID (Idira Privilege Cloud). To reverse this action, run the idira-identity-response-resume-session command. This command does not support SSH or OPM sessions. Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-suspend-session`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| session_guid | The session GUID (from idira-identity-response-list-sessions). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.SessionAction.SessionGuid | String | The session GUID. | 
| IdiraIdentityResponse.SessionAction.Action | String | The action performed \(Suspend\). | 
| IdiraIdentityResponse.SessionAction.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-resume-session

***
Resumes a suspended privileged session by GUID (Idira Privilege Cloud). Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-resume-session`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| session_guid | The session GUID (from idira-identity-response-list-sessions). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.SessionAction.SessionGuid | String | The session GUID. | 
| IdiraIdentityResponse.SessionAction.Action | String | The action performed \(Resume\). | 
| IdiraIdentityResponse.SessionAction.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-rotate-credential

***
Triggers an immediate CPM credential change on a privileged account (Idira Privilege Cloud). Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-rotate-credential`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_id | The internal account ID (from idira-identity-response-get-account). | Required | 
| change_creds_for_group | Whether the CPM changes credentials on all accounts in the same group. Possible values are: true, false. Default is false. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.CredentialAction.AccountId | String | The internal account ID. | 
| IdiraIdentityResponse.CredentialAction.Action | String | The action performed \(Rotate\). | 
| IdiraIdentityResponse.CredentialAction.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-verify-credential

***
Marks a privileged account for CPM verification to confirm the credential is valid (Idira Privilege Cloud). Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-verify-credential`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_id | The internal account ID (from idira-identity-response-get-account). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.CredentialAction.AccountId | String | The internal account ID. | 
| IdiraIdentityResponse.CredentialAction.Action | String | The action performed \(Verify\). | 
| IdiraIdentityResponse.CredentialAction.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-vault-account

***
Brings an unmanaged, risky privileged account under Idira management (Idira Privilege Cloud). Requires the Privilege Cloud URL.

#### Base Command

`idira-identity-response-vault-account`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| platform_id | The platform definition to assign (case-sensitive). | Required | 
| safe_name | The target Safe. | Required | 
| name | The account object name. | Optional | 
| address | The machine name or address. | Optional | 
| username | The account username. | Optional | 
| secret_type | The secret type. Possible values are: password, key. | Optional | 
| secret | The password or SSH key value. | Optional | 
| automatic_management_enabled | Whether to enable CPM automatic management. Possible values are: true, false. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.Account.id | String | The assigned internal account ID. | 
| IdiraIdentityResponse.Account.name | String | The account object name. | 
| IdiraIdentityResponse.Account.safeName | String | The Safe the account was added to. | 
| IdiraIdentityResponse.Account.platformId | String | The platform of the account. | 
| IdiraIdentityResponse.Account.Success | Boolean | Whether the account was vaulted. | 

### idira-identity-response-disable-access-policy

***
Revokes standing or just-in-time access by disabling a Secure Infrastructure Access (SIA) policy. The command preserves all other policy settings. To reverse this action, run the idira-identity-response-enable-access-policy command. Requires the SIA URL.

#### Base Command

`idira-identity-response-disable-access-policy`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| policy_id | The policy UUID (from the SIA access-policies list). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.AccessPolicy.PolicyId | String | The policy UUID. | 
| IdiraIdentityResponse.AccessPolicy.PolicyName | String | The policy name. | 
| IdiraIdentityResponse.AccessPolicy.PreviousStatus | String | The policy status before the action. | 
| IdiraIdentityResponse.AccessPolicy.Status | String | The status the policy was set to. | 
| IdiraIdentityResponse.AccessPolicy.Success | Boolean | Whether the action succeeded. | 

### idira-identity-response-enable-access-policy

***
Restores access by enabling a previously disabled Secure Infrastructure Access (SIA) policy. The command preserves all other policy settings. Requires the SIA URL.

#### Base Command

`idira-identity-response-enable-access-policy`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| policy_id | The policy UUID (from the SIA access-policies list). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IdiraIdentityResponse.AccessPolicy.PolicyId | String | The policy UUID. | 
| IdiraIdentityResponse.AccessPolicy.PolicyName | String | The policy name. | 
| IdiraIdentityResponse.AccessPolicy.PreviousStatus | String | The policy status before the action. | 
| IdiraIdentityResponse.AccessPolicy.Status | String | The status the policy was set to. | 
| IdiraIdentityResponse.AccessPolicy.Success | Boolean | Whether the action succeeded. | 
