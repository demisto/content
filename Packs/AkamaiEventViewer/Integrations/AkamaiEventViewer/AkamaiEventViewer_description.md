Note: This is a beta Integration, which lets you implement and test pre-release software. Since the integration is beta, it might contain bugs. Updates to the integration during the beta phase might include non-backward compatible features. We appreciate your feedback on the quality and usability of the integration to help us identify issues, fix them, and continually improve.

## Akamai Event Viewer

### Authentication

The integration uses Akamai EdgeGrid authentication. To create API credentials:

1. In Akamai Control Center, go to **Identity & Access Management** > **API clients**.
2. Create an API client with access to the **Event Viewer APIs** service. The minimum required access level is **READ-ONLY**.
3. Copy the **host**, **client token**, **access token**, and **client secret** into the integration instance.

### Notes

- Enter only the host in **Server URL**. The `/event-viewer-api/v1` base path is appended automatically.
- The first fetch collects events from the last minute.
- Event times are sent to the API in UTC.

For more information, see the [Akamai Event Viewer API documentation](https://techdocs.akamai.com/event-viewer/reference/api-get-started).
