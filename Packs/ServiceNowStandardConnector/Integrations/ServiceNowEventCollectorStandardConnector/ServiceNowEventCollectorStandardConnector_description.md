Use ServiceNow Event Collector (Standard Connector) on Cortex XSIAM with a ServiceNow user that has the `rest_api_explorer` and `web_service_admin` roles. To use the **Case** API endpoint, the user needs one of these roles: `csm_ws_integration`, `sn_customerservice.customer` or `sn_customerservice.consumer`.

This integration is configured from the ServiceNow connector (Log Collection), with the OAuth 2.0 Client Credentials Flow or Sign in with ServiceNow connection. The `service-now-oauth-login` command is not available: the connector does not use the OAuth 2.0 password grant.
