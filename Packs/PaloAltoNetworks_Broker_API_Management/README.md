This integration is currently in Preview, providing early access to integrations built for
emerging use cases. Preview content has not yet reached General Availability (GA) quality
standards and differs from standard releases in the following ways:

- **Support:** Assistance is limited; bug fixes are deprioritized compared to GA content and are
  not covered under standard SLAs.
- **Stability:** Functionality has been validated in a limited capacity and may be incomplete.
  Breaking changes may occur without notice (for example, due to underlying API updates).
- **Environment:** Validation in a non-production environment is recommended prior to
  production deployment.

Preview integrations in this pack: **Palo Alto Networks Broker API Management**

Use this pack to manage Cortex Broker VMs in bulk, through the Cortex tenant API and each broker's on-appliance API.

## What does this pack do?

The Palo Alto Networks Broker API Management integration provides commands to:

- List the Broker VMs registered with the tenant, and change their settings: name, FQDN, proxy, NTP, web UI port, internal network, auto-upgrade, SSH, SSL certificates, and trusted CA.
- Reboot, shut down, upgrade, and remove brokers, and check the status of these actions.
- Create registration tokens and get download links for Broker VM installation images.
- Get, activate, update, and deactivate broker applets, download the WEC client certificate, and start Network Mapper scans.
- Request, check, and download broker log bundles.
- Reset a new broker's factory admin password and register brokers to a Cortex tenant directly on the appliance.
- Configure each broker's network interface, internal subnet, proxy, NTP servers, SSL certificate, and trusted CA directly on the appliance.
