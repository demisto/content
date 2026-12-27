Fetch watcher alerts from the Intel 471 Alerts Stream feed. Use the **Intel 471 backend** integration parameter to choose the API:

* **TITAN** — Titan API (`api.intel471.com`) for old Titan based alerts.
* **Verity471** — Verity471 API (`api.intel471.cloud`) for Verity471 based alerts.

**Credentials**

* **Username** and **Password** — API credentials for Titan
* **CLIENT_ID** and **CLIENT_SECRET** — API credentials for Verity471

Depends on selected backend:
  * **TITAN:** obtain your API credentials from [Titan API settings](https://titan.intel471.com/).
  * **Verity471:** request API credentials through the [Intel471 Developer Portal](https://developer.intel471.com/) (organization SSO sign-up / login).

Set **Intel 471 backend** and credentials so they match the same provisioning path (Titan vs Verity471).
