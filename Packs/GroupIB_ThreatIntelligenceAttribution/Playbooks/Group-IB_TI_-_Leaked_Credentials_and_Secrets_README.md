Responds to the leak incidents: GIB Data Breach (your users' credentials in a breach dump), GIB OSI Git Leak (your secrets in a public repository) and GIB OSI Public Leak (your data on a paste or code-sharing site). For a breach the playbook keeps the leaked accounts whose address is in CorporateDomains, looks them up in your directory, then resets their passwords and ends their sessions; the analyst is asked first, with the number of accounts, unless AutoResetPassword is True. With CorporateDomains empty every leaked account is kept and the analyst is always asked. For a git leak with a detected secret, RotateCredentials set to False leaves the cloud credentials alone. Otherwise the playbook runs Cloud Credentials Rotation - Generic on the credentials that the inputs name (under Ask, after the analyst agrees), and the analyst then confirms that the leaked credentials no longer work; when the inputs lack what the rotation needs, which the description of RotateCredentials lists, the analyst rotates the credentials by hand instead. The playbook also mails the committers whose address is in CorporateDomains and opens a ticket for the developers, each as the inputs allow. For a public leak it routes payment card data to the fraud team and leaves the rest to the analyst. A reset, a session clear, a rotation, a mail or a ticket that fails goes to the analyst as a task. The sub-playbooks and the mail steps use whichever directory, IAM, mail and ticketing integrations are enabled on your Cortex XSOAR; the rotation needs the integrations that the description of CloudProvider lists.

Containment Plan - Clear User Sessions, Eradication Plan - Reset Password and Ticket Management - Generic ship only for Cortex XSIAM and Cortex Platform; on a tenant without them, the playbook asks the analyst to do these steps by hand.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

* Account Enrichment - Generic v2.1
* Cloud Credentials Rotation - Generic
* Containment Plan - Clear User Sessions
* Eradication Plan - Reset Password
* Ticket Management - Generic

### Integrations

* The mail sender integration enabled on your Cortex XSOAR (send-mail)

### Scripts

* DeleteContext
* Set
* SetAndHandleEmpty

### Commands

* send-mail

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| Emails | The leaked e-mail addresses of a breach. | ${incident.gibemails} | Optional |
| CorporateDomains | Comma-separated e-mail domains of your organization. With it set, the playbook acts only on the accounts and mails only the committers whose address is in one of the domains. Empty: every leaked account counts as yours, the analyst is asked before the reset whatever AutoResetPassword says, and no committer is mailed. |  | Optional |
| Username | The names your directory and IAM know the leaked accounts by; the e-mail addresses by default. With CorporateDomains set, only the names that are e-mail addresses in those domains are kept. | ${incident.gibemails} | Optional |
| IAMUserDomain | The domain suffix of the account in your IAM, with its @ (@example.com), for a Username without a domain; Account Enrichment - Generic v2.1 appends it for the IAM lookup. Leave it empty when Username is an e-mail address. |  | Optional |
| AutoResetPassword | True resets the passwords and ends the sessions without asking the analyst. It applies only with CorporateDomains set. | False | Optional |
| SecretTypes | The secret types Group-IB detected in the leaked files (password, api_key, bearer, ...). | ${incident.gibosigitrepositoryfilestable.datafound} | Optional |
| CommitterEmails | The e-mail addresses of the committers of the leaked files; a file with several revisions lists them in one cell, comma-separated. | ${incident.gibosigitrepositoryfilestable.authoremail} | Optional |
| NotifyCommitters | True mails the committers whose address is in CorporateDomains through the mail sender integration. | False | Optional |
| RotateCredentials | What to do with the cloud credentials of a git leak with a detected secret: Ask (an analyst decides; any other value counts as Ask), True (rotate without asking) or False (never). Ask and True run Cloud Credentials Rotation - Generic only when the inputs give it CloudProvider, CloudIdentityType, an identifier of the credentials (AWSAccessKeyID, CloudUserID, AzureAppID, AzureObjectID, or GCPServiceAccountEmail with GCPZone and GCPProject) and, for the identity types User and IAM, CloudRemediationType; with any of them missing, the analyst gets a task to rotate the credentials by hand. After the rotation the analyst confirms that the leaked credentials no longer work. | Ask | Optional |
| CloudProvider | The cloud provider of the leaked credentials for Cloud Credentials Rotation - Generic: AWS, Azure or GCP (GCP in capital letters). The rotation acts only with the provider's integrations enabled: AWS - Identity and Access Management and AWS - EC2 for AWS; Entra ID Applications for Azure, with Entra ID Users as well for a user; GCP-IAM and Google Cloud Compute for a GCP service account; Google Workspace Admin for a Google Workspace user. |  | Optional |
| CloudRemediationType | What Cloud Credentials Rotation - Generic does for a user (the identity types User and IAM); the rotation is not called for a user while this input is empty. AWS: Deactivate (deactivates the access key in AWSAccessKeyID; the sub-playbook passes no user name, so the key is looked for under the user that the AWS - Identity and Access Management instance signs in as), Reset (sets a new console password for CloudUserID; the user's access keys stay active) or ALL (both). Azure: Reset (sends a password update through the Entra ID Users integration), Revoke (ends the user's sessions; the password stays) or ALL (both). GCP, for a Google Workspace user: Reset (sets a new password); Revoke and ALL need a client ID, for which this playbook has no input. Spell the value as it is written here. An Azure application and a GCP service account take no remediation type. |  | Optional |
| CloudIdentityType | Whose credentials leaked, spelled as Cloud Credentials Rotation - Generic reads it. AWS: User. Azure: IAM (a user) or Application; for an application the sub-playbook adds a secret that is valid for one hour and removes none, so the leaked secret works until you delete it. GCP: User (a Google Workspace user) or SERVICE_ACCOUNT; every user-managed key of the service account is disabled and a new key is created. |  | Optional |
| AWSAccessKeyID | The ID of the leaked AWS access key, for Cloud Credentials Rotation - Generic. |  | Optional |
| CloudUserID | The user the leaked credentials belong to, for Cloud Credentials Rotation - Generic: an AWS user name, the e-mail address or ID of a Google Workspace user, or an Azure user ID or principal name. |  | Optional |
| GCPServiceAccountEmail | The e-mail address of the Google Cloud service account whose key leaked, for Cloud Credentials Rotation - Generic. |  | Optional |
| GCPProject | The Google Cloud project of that service account, in the form projects/my-project-123. Cloud Credentials Rotation - Generic looks the service account up among the first 100 service accounts of the project. |  | Optional |
| GCPZone | The Google Cloud zone of the instances that run as that service account (us-central1-c). Cloud Credentials Rotation - Generic lists the zone's instances that use the account before it disables the keys, and acts on a service account only with a zone set. |  | Optional |
| AzureAppID | The application (client) ID of the Azure application whose secret leaked, for Cloud Credentials Rotation - Generic. |  | Optional |
| AzureObjectID | The object ID of that application's service principal. |  | Optional |
| CreateTicket | True opens a ticket for the developers of a leaked repository. | False | Optional |
| TicketAssignmentGroup | The ServiceNow assignment group of the ticket. |  | Optional |
| FraudTeamEmail | The address the card data of a public leak is reported to. Empty leaves it to the analyst. |  | Optional |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| Account.Username | The leaked accounts as the directory knows them. | unknown |
| ServiceNow.Ticket.ID | The ticket opened for the developers. | string |

## Playbook Image

---

![Group-IB TI - Leaked Credentials and Secrets](../doc_files/Group-IB_TI_-_Leaked_Credentials_and_Secrets.png)
