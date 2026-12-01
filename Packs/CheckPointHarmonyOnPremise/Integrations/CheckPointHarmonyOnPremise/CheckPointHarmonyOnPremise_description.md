### Custom Integration (BYOI)
#### Integration Author: Antonia Faruq
No vendor support is provided. This integration uses the Harmony management console's internal web API, so a Harmony upgrade may change endpoints or payloads.
***
## Check Point Harmony Endpoint (On-Prem)
- This section explains how to configure the instance in Cortex XSOAR:
- **Harmony Server**: IP or FQDN of the Harmony management server (`https://` is added automatically).
- **Credentials**: Harmony username and password.
- **Trust any certificate**: usually required for on-prem self-signed certificates.
- **Front bundle / Branch name** (optional): default `20648489` / `master`. Change only if login fails after a Harmony upgrade.
- Turn off **Fetches incidents**, **Fetches indicators** and **Can fetch samples**. They are not supported.
- Click **Test** to verify login.

### Commands
- `checkpoint-harmony-login`: returns the session ID and token (cached, auto-renewed, valid about 6 minutes).
- `checkpoint-harmony-ioc-search`: searches IOCs by `ioc_type` and `ioc_value`.
- `checkpoint-harmony-ioc-add`: adds IOCs (`MD5`, `SHA1`, `IP`, `URL`, `Domain`). Accepts comma-separated values of one type, skips existing IOCs and confirms the result (`ADDED`, `SUBMITTED` or `EXIST`).

No token or session ID input is needed in playbooks. The integration handles login automatically.

---
Notes: IOCs are created only (no update or delete). `SHA256` has not been verified on this server.