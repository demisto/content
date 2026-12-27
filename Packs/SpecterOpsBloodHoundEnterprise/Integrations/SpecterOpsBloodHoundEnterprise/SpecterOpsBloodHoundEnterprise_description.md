## BloodHound Enterprise
BloodHound Enterprise reduces risk in Active Directory and Microsoft Azure environments by continuously identifying and quantifying attack paths that attackers use to escalate privileges. The SpecterOps BloodHound Enterprise integration enables automated retrieval of attack path findings from BloodHound into Cortex XSOAR, streamlining incident creation and investigation.

### Set up a SpecterOps BloodHound Enterprise integration instance

Configure a SpecterOps BloodHound Enterprise integration instance by providing the following mandatory details:
- **(Required)** BloodHound Enterprise Domain (for example, https://example.bloodhoundenterprise.io)
- **(Required)** Token ID and Token Key (credentials field)
- Proxy URL
- Proxy URL username
- Proxy URL password
- Finding environment
- Finding category

### Configure the Instance to Fetch Attack Paths from BloodHound Enterprise
- **(Required)** Select the **Fetches incidents** checkbox.
- Set the **Incident Type** to SpecterOpsBloodHoundEnterprise Attack Path.
- **(Required)** Choose the **Incidents Fetch Interval** for fetching attack paths (Default is 10 mins).
- When **Create indicators** is enabled, fetch creates **SpecterOps User**, **SpecterOps Computer**, and **SpecterOps Group** indicators for principals on newly ingested attack paths. The setting is off by default; enable it explicitly if you want Threat Intel indicators from fetch.

### Threat Intel: Delete vs Delete and exclude
If indicators do not reappear after a fetch, check **Settings → Object setup → Indicators → Exclusion list**. **Delete and exclude** blocks the same values from being created again (including via fetch). Use **Delete** only when you want to clear test data and allow the next fetch to recreate indicators.

### Get the BloodHound Enterprise API Token ID and Token Key
- Log in to your BloodHound Enterprise (BHE) tenant.
- From the left sidebar, navigate to **My Profile**.
- Select **API Key Management**.
- Click **Create Token**.
- Enter a descriptive name for the token and click **Save**.
- Copy and securely store the displayed API Key/ID pair, then click **Close**.
  - The **ID** corresponds to the **Token ID** in the integration credentials field.
  - The **Key** corresponds to the **Token Key** in the integration credentials field.