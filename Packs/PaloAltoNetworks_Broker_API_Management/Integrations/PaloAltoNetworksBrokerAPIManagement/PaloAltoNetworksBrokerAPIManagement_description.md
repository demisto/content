## Palo Alto Networks Broker API Management

The integration uses two authentication methods, one per command family:

- **Tenant commands (`broker-tenant-*`)**: a Cortex API key and its key ID.
- **Appliance commands (`broker-appliance-*`)**: the broker admin password, which the integration exchanges for a 10-minute access token on each broker.

### Tenant API key

1. In Cortex, navigate to **Settings** > **Configurations** > **Integrations** > **API Keys** and click **New Key**. Assign a role with the **Data Broker** > **Broker Service** > **View/Edit** permission.
2. Copy the key into **API Key** and its ID into **API Key ID**.
3. Enter the tenant API address (`https://api-[tenant]`) in **Tenant URL**.

### Broker appliance access

1. Use brokers running Broker VM version 32 or later. Ubuntu-based brokers do not support the on-appliance API.
2. Reset each broker's factory admin password first, with `broker-appliance-initial-password-reset`. Every other appliance command works only after that.
3. Enter the broker admin password in **Default Broker Admin Password**. Appliance commands use it when their `admin_password` argument is not given.
4. Run the integration instance on a Cortex engine that can reach the brokers' addresses, or directly from Cortex when the brokers are reachable from it.
5. Select **Trust any certificate (not secure)** while the brokers still use their self-signed certificate.
6. Enter broker addresses with their scheme and port, for example `https://192.0.2.10:4443`. When the scheme is missing, `https://` is added.

### Signing in to brokers

Appliance commands sign in to each broker by themselves before they run. You don't need to run `broker-appliance-token-create` first. Use it only to check the admin password, or to get a 10-minute token for calling the broker API by hand or for commands run with `get_token=false` and the token in `access_token`.

`broker-appliance-network-interface-update` runs only with `confirm=true`. A wrong interface configuration can make the broker unreachable, and console recovery may be required.

### Configuration

| Parameter | Required | Description |
| --- | --- | --- |
| Tenant URL | Yes | Cortex tenant API address, `https://api-[tenant]`. |
| API Key | Yes | Cortex API key with Data Broker > Broker Service > View/Edit. |
| API Key ID | Yes | ID of the API key. |
| Default Broker Admin Password | No | Used by `broker-appliance-*` commands when `admin_password` is not given. |

### Known limitations

- The **Test** button checks the tenant connection only.
- On each broker, the password reset and token endpoints allow 5 calls per minute per source IP, and the network configuration endpoints allow 1 call per second.
- `broker-appliance-token-create` shows the access token in the War Room, where anyone who sees it can use it for up to 10 minutes.