## Overview

---

Palo Alto Networks Strata Logging Service XSOAR Connector provides cloud-based, centralized log storage and aggregation for your on-premises, virtual (private cloud and public cloud) firewalls, for Prisma Access, and for cloud-delivered services such as Cortex XDR.
This integration was tested with version 2 of Strata Logging Service XSOAR Connector.

---

## Configure Strata Logging Service XSOAR Connector on Cortex XSOAR

---

1. Go to the [HUB](https://apps.paloaltonetworks.com/apps) and log in using your Palo Alto Networks credentials.
2. Under the `Cortex XSOAR` app, select the relevant instance. If you don't have an active `Cortex XSOAR` app, check out the Hub [Docs site](https://docs.paloaltonetworks.com/hub/hub-getting-started/get-started) to learn about app activation.
3. Get the credentials from the HUB authentication page (see [Credentials](#credentials)):
    * **Cortex Gateway (recommended)**: Click **Start Authorization Process** and complete the authentication process to get the **Encryption Key**, **Client Secret**, and **Registration ID**.
    * **OProxy (deprecated)**: See [Legacy OProxy Authentication (Deprecated)](#legacy-oproxy-authentication-deprecated).
4. Depending on your tenant, navigate to either of the following:
    * Cortex Agentix: **Settings** > **Data Collection** > **Data Sources & Integrations**.
    * Cortex XSOAR: **Settings** > **Integrations** > **Instances**.
5. Search for Strata Logging Service.
6. Click **Add instance** to create and configure a new integration instance.
    * **Name**: A textual name for the integration instance.
    * **Encryption Key**: From the authentication process.
    * **Client Secret** OR **Authentication Token**: From the authentication process. Provide exactly one of them.
    * **Registration ID**: From the authentication process.
        * The token retrieval URL is inferred based on the tenant's FedRAMP status unless explicitly specified in the **Registration ID** parameter in the format `REGISTRATION_ID@URL`.
    * **Use commercial gateway | Disclaimer: By enabling this feature, you acknowledge that it initiates outbound queries and connections to a commercial (non-FedRAMP) environment, and that your organization assumes sole responsibility for its own FedRAMP compliance and any associated risks.**
        * By enabling this feature, you acknowledge and agree to the following on behalf of your organization:
            * Authority to Enable: You represent and warrant that you are authorized by your organization to enable this feature, accept these terms, and assume the associated compliance responsibilities on its behalf.
            * Non-FedRAMP Commercial Environment: This optional feature initiates outbound calls, queries, and/or data transfers from your FedRAMP-authorized environment to a commercial environment outside the FedRAMP authorization boundary.
            * Authorized Endpoints Only: Your organization will configure and use this feature strictly in accordance with all applicable restrictions, including those outlined in the Customer Responsibility Matrix (CRM) and System Security Plan (SSP), and will only connect to trusted, approved, and authorized endpoints.
            * Assumption of Risk & Compliance: Upon enabling this feature, your organization assumes sole responsibility for assessing this data flow, obtaining written risk acceptance from its Authorizing Official (AO) prior to use where required, and managing all compliance obligations and risks, including any potential compliance violations.
    * **Maximum result polls per page**: Optional. The maximum number of times to check whether a query has finished, for each page of results. Each check takes about 1 to 3 seconds. Leave empty for no limit (default). To stop slow queries earlier, enter a number such as 60. Must be a positive number.
    * **proxy**: Use system proxy settings.
    * **insecure**: Trust any certificate (not secure).
    * **Fetch incidents**: Whether to fetch incidents.
    * **First fetch time**: First fetch time (\<number\> \<time unit\>, e.g., 12 hours, 7 days, 3 months, 1 year).
    * **Fetch Table**: The table incidents are fetched from.
    * **Fetch Filter**: A query used to filter the fetched incidents. Cannot be used in combination with specific **Severity of events to fetch (Firewall)** or **Subtype of events to fetch (Firewall)** values. When using a Fetch Filter, leave those parameters empty or set them to "all".
    * **Severity of events to fetch (Firewall)**: Select from all, Critical, High, Medium, Low, Informational, or Unused.
    * **Subtype of events to fetch (Firewall)**: Select from all, attack, url, virus, spyware, vulnerability, file, scan, flood, packet, resource, data, url-content, wildfire, extpcap, wildfire-virus, http-hdr-insert, http-hdr, email-hdr, spyware-dns, spyware-wildfire-dns, spyware-wpc-dns, spyware-custom-dns, spyware-cloud-dns, spyware-raven, spyware-wildfire-raven, spyware-wpc-raven, wpc-virus, or sctp.
7. Click **Test** to validate the credentials and connection.

### Credentials

* The authentication process in the HUB provides a set of credentials: an **Encryption Key**, a **Client Secret**, and a **Registration ID**.
* Using the same set of credentials in multiple integration instances, including instances on different tenants, is supported but not recommended. When one instance authenticates, other instances using the same credentials are signed out, which can interrupt running commands and fetches. Use each set of credentials in a single integration instance.

### Connecting a FedRAMP Tenant to a Commercial Strata Logging Service Instance

By default, a FedRAMP tenant connects to the FedRAMP Cortex Gateway. To connect to a commercial (non-FedRAMP) instance, select the **Use commercial gateway | Disclaimer: By enabling this feature, you acknowledge that it initiates outbound queries and connections to a commercial (non-FedRAMP) environment, and that your organization assumes sole responsibility for its own FedRAMP compliance and any associated risks.** checkbox in the advanced settings. This works with both authentication methods and shows which instances use the commercial gateway.

Alternatively, specify the token retrieval URL in the **Registration ID** parameter. This takes precedence over the checkbox:

* Client Secret: `REGISTRATION_ID@https://cortex-gateway.paloaltonetworks.com`
* Authentication Token: `REGISTRATION_ID@https://oproxy.demisto.ninja`

### Legacy OProxy Authentication (Deprecated)

The legacy OProxy authentication uses an **Authentication Token** instead of a **Client Secret**.

* To get the credentials, insert the `license ID` and the `Customer Name` in the required fields of the HUB authentication page, then complete the authentication process to get the **Encryption Key**, **Authentication Token**, and **Registration ID**.
  * To get the `license ID`, run the command `!GetLicenseID` in the War Room.
  * To get the `Customer Name`, go to **Settings** > **ABOUT** > **License**.
* Existing instances configured with an **Authentication Token** continue to work. Once the **Authentication Token** expires, complete the authentication process in the HUB again and reconfigure the instance with the new credentials.
* The integration selects the authentication method by the configured secret. Provide either a **Client Secret** or an **Authentication Token**, but not both.
* Replacing an **Authentication Token** with a **Client Secret** in an existing instance triggers a new authentication.
* To connect a FedRAMP tenant to a commercial (non-FedRAMP) Strata Logging Service instance, see [Connecting a FedRAMP Tenant to a Commercial Strata Logging Service Instance](#connecting-a-fedramp-tenant-to-a-commercial-strata-logging-service-instance).
* The `oproxy.demisto.ninja` domain must be accessible.

## CDL Server - API Calls Caching Mechanism

The integration implements a caching mechanism for repetitive errors when requesting an access token from the CDL server.
When the integration reaches the limit of allowed calls, the following error will be shown:

```We have found out that your recent attempts to authenticate against the CDL server have failed. Therefore, we have limited the number of calls that the CDL integration performs.```

The integration will re-attempt authentication if the command was called under the following cases:

1. First hour - once every minute.
2. First 48 hours - once in 10 minutes.
3. After that, every 60 minutes.

To try authenticating again, run the 'cdl-reset-authentication-timeout' command and retry.
