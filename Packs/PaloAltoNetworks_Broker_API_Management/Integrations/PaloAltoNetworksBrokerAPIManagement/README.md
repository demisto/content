This connector is currently in Preview, providing early access to integrations built for
emerging use cases. Preview content has not yet reached General Availability (GA) quality
standards and differs from standard releases in the following ways:

- **Support:** Assistance is limited; bug fixes are deprioritized compared to GA content and are
  not covered under standard SLAs.
- **Stability:** Functionality has been validated in a limited capacity and may be incomplete.
  Breaking changes may occur without notice (for example, due to underlying API updates).
- **Environment:** Validation in a non-production environment is recommended prior to
  production deployment.

Manages Cortex Broker VMs in bulk, through the Cortex tenant API (registered brokers, settings, lifecycle, applets, and log bundles) and each broker's on-appliance API (bootstrap, registration, and network configuration).

## Prerequisites

The integration uses two authentication methods, one per command family:

- **Tenant commands (`broker-tenant-*`)**: a Cortex API key and its key ID.
- **Appliance commands (`broker-appliance-*`)**: the broker admin password, which the integration exchanges for a 10-minute access token on each broker.

### Tenant API key

1. In Cortex, navigate to **Settings** &gt; **Configurations** &gt; **Integrations** &gt; **API Keys** and click **New Key**. Assign a role with the **Data Broker** &gt; **Broker Service** &gt; **View/Edit** permission.
2. Copy the key into **API Key** and its ID into **API Key ID**.
3. Enter the tenant API address (`https://api-[tenant]`) in **Tenant URL**.

### Broker appliance access

1. Use brokers running Broker VM version 32 or later. Ubuntu-based brokers do not support the on-appliance API.
2. Reset each broker's factory admin password first, with `broker-appliance-initial-password-reset`. Every other appliance command works only after that.
3. Enter the broker admin password in **Default Broker Admin Password**. Appliance commands use it when their `admin_password` argument is not given.
4. Run the integration instance on a Cortex engine that can reach the brokers' addresses, or directly from Cortex when the brokers are reachable from it.
5. Select **Trust any certificate (not secure)** while the brokers still use their self-signed certificate.
6. When running appliance commands, enter broker addresses with their scheme and port, for example `https://192.0.2.10:4443`. When the scheme is missing, `https://` is added.

### Signing in to brokers

Appliance commands automatically authenticate to each broker before they run. You do not need to run `broker-appliance-token-create` first; use it only to check the admin password or to get a 10-minute access token for calling the broker API manually. To use such a token in an appliance command, run the command with `get_token=false` and the token in `access_token`.

### Backup, restore, and replicate

- `broker-tenant-vm-backup` saves a broker's settings and the settings of its active applets to a JSON file. The DSPM Database and DSPM Fileshare applets can't be backed up.
- `broker-tenant-vm-restore` applies a backup file to the same broker or another one. Certificates, the proxy password, and applet passwords and keys are not returned by the API, so they are not restored; the results list the applet fields to set again.
- `broker-tenant-applet-replicate` copies applet settings from one broker to others, by device name, with the same limits on passwords and keys.

## Configure Palo Alto Networks Broker API Management in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Tenant URL | The Cortex tenant API address, in the format `https://api-<tenant>`. | True |
| API Key ID | The Cortex API key ID and API key. The API key role must have the Data Broker &gt; Broker Service &gt; View/Edit permission. | True |
| API Key | The Cortex API key. | True |
| Trust any certificate (not secure) | Whether to skip SSL certificate verification for the tenant and broker connections. | False |
| Use system proxy settings | Whether to use the system proxy settings for the tenant and broker connections. | False |
| Default Broker Admin Password | The broker admin password that broker-appliance commands use when their admin_password argument is not given. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### broker-tenant-vm-list

***
Lists the Broker VMs registered with the tenant, optionally filtered by ID or name.

#### Base Command

`broker-tenant-vm-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of exact broker device IDs. | Optional |
| device_names | A comma-separated list of broker names. The * and ? wildcards are supported. | Optional |
| limit | The maximum number of brokers to return. Default is 50. | Optional |
| all_results | Whether to return all brokers, ignoring the limit. Possible values are: true, false. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.VM.device_id | String | The unique identifier of the broker within the tenant. |
| PaloAltoNetworksBroker.VM.device_name | String | The display name of the broker. |
| PaloAltoNetworksBroker.VM.status | String | The connectivity status of the broker (for example, CONNECTED or DISCONNECTED). |
| PaloAltoNetworksBroker.VM.version | String | The Broker VM platform version. |
| PaloAltoNetworksBroker.VM.os_updates_status | String | The status of the broker operating system updates. |
| PaloAltoNetworksBroker.VM.os_updates_version | String | The installed operating system updates version. |
| PaloAltoNetworksBroker.VM.latest_os_updates_version | String | The latest available operating system updates version. |
| PaloAltoNetworksBroker.VM.external_interface | String | The IP address of the broker's externally facing interface. |
| PaloAltoNetworksBroker.VM.all_interfaces | String | The IP addresses of every configured interface. |
| PaloAltoNetworksBroker.VM.cluster_name | String | The cluster the broker belongs to, or null for a standalone broker. |
| PaloAltoNetworksBroker.VM.configuration_status | String | The configuration status of the broker (for example, UP_TO_DATE). |
| PaloAltoNetworksBroker.VM.cpu_usage | Number | The recent CPU usage as a percentage (0-100). |
| PaloAltoNetworksBroker.VM.memory_usage | Number | The recent memory usage as a percentage (0-100). |
| PaloAltoNetworksBroker.VM.disk_usage | Number | The recent disk usage as a percentage (0-100). |
| PaloAltoNetworksBroker.VM.last_seen | Date | The time of the broker's last sync, in ISO 8601 format (for example, 2026-12-02T07:25:27.810000+00:00). |
| PaloAltoNetworksBroker.VM.upgrade_time | Date | The time of the broker's last upgrade, in ISO 8601 format (for example, 2026-12-01T15:08:35.979000+00:00). |
| PaloAltoNetworksBroker.VM.fqdn | String | The fully qualified domain name of the broker. |
| PaloAltoNetworksBroker.VM.proxy_server.type | String | The protocol of the configured outbound proxy. |
| PaloAltoNetworksBroker.VM.proxy_server.address | String | The address of the configured outbound proxy. |
| PaloAltoNetworksBroker.VM.proxy_server.port | String | The port of the configured outbound proxy. |
| PaloAltoNetworksBroker.VM.proxy_server.username | String | The username of the configured outbound proxy. |
| PaloAltoNetworksBroker.VM.web_ui_listening_port | String | The port the broker web UI listens on. |
| PaloAltoNetworksBroker.VM.ntp_servers | String | The configured NTP servers. |
| PaloAltoNetworksBroker.VM.internal_network_subnet | String | The broker internal subnet CIDR. |
| PaloAltoNetworksBroker.VM.auto_upgrade.enabled | Boolean | Whether auto-upgrade is enabled. |
| PaloAltoNetworksBroker.VM.auto_upgrade.days_in_week | String | The days of the week the upgrade window applies. |
| PaloAltoNetworksBroker.VM.auto_upgrade.schedule | String | The upgrade schedule type (any or specific). |
| PaloAltoNetworksBroker.VM.auto_upgrade.schedule_from | String | The start of the upgrade window, in HH:MM format. |
| PaloAltoNetworksBroker.VM.auto_upgrade.schedule_to | String | The end of the upgrade window, in HH:MM format. |
| PaloAltoNetworksBroker.VM.auto_upgrade.timezone | String | The time zone of the upgrade window. |
| PaloAltoNetworksBroker.VM.monitoring | Boolean | Whether monitoring metric collection is enabled. |
| PaloAltoNetworksBroker.VM.ssh_access.type | String | The SSH access state (enabled or disabled). |
| PaloAltoNetworksBroker.VM.ssh_access.welcome_message | String | The SSH login banner. |
| PaloAltoNetworksBroker.VM.ssh_access.ssh_public_keys | String | The authorized SSH public keys. |
| PaloAltoNetworksBroker.VM.ssl_server_certificates.server_certificate.name | String | The display name of the installed SSL server certificate. |
| PaloAltoNetworksBroker.VM.ssl_server_certificates.server_certificate.expires_on | Date | The expiration time of the SSL server certificate, in ISO 8601 format (for example, 2028-09-30T14:24:23+00:00). |
| PaloAltoNetworksBroker.VM.ssl_server_certificates.private_key | String | The display name of the private key file. |
| PaloAltoNetworksBroker.VM.trusted_ca_certificate.name | String | The display name of the custom trusted CA certificate. |
| PaloAltoNetworksBroker.VM.trusted_ca_certificate.expires_on | Date | The expiration time of the custom trusted CA certificate, in ISO 8601 format (for example, 2031-10-02T13:30:00+00:00). |
| PaloAltoNetworksBroker.VM.apps.name | String | The display name of a configured applet. |
| PaloAltoNetworksBroker.VM.apps.status | String | The runtime status of a configured applet. |
| PaloAltoNetworksBroker.VM.apps.errors | Unknown | The errors or warnings an applet reported. |

#### Command example

```!broker-tenant-vm-list device_names="broker-eu-*" limit=10```

### broker-tenant-vm-update

***
Changes the settings of one or more brokers. Only the arguments that are given are changed. Returns the action ID right away.

#### Base Command

`broker-tenant-vm-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs to update. | Required |
| name | The new display name of the broker. | Optional |
| fqdn | The new fully qualified domain name of the broker. | Optional |
| proxy_type | The outbound proxy protocol. Possible values are: none, http, socks4, socks5. | Optional |
| proxy_host | The outbound proxy host. | Optional |
| proxy_port | The outbound proxy port (1-65535). | Optional |
| proxy_user | The outbound proxy username. | Optional |
| proxy_password | The outbound proxy password. | Optional |
| webui_port | The port the broker web UI listens on (1-65535). | Optional |
| ntp_servers | A comma-separated list of NTP server hostnames or IP addresses. | Optional |
| internal_network | The internal network, as an IPv4 CIDR (for example, 172.16.0.0/24). | Optional |
| auto_upgrade | Whether auto-upgrade is enabled. Possible values are: true, false. | Optional |
| upgrade_days | A comma-separated list of the days of the week the upgrade window applies. Possible values are: Monday, Tuesday, Wednesday, Thursday, Friday, Saturday, Sunday. | Optional |
| upgrade_start_time | The start of the upgrade window, in 24-hour HH:MM format. | Optional |
| upgrade_end_time | The end of the upgrade window, in 24-hour HH:MM format. The window must be at least 4 hours long. | Optional |
| upgrade_timezone | The IANA time zone of the upgrade window (for example, UTC or Europe/Berlin). | Optional |
| upgrade_schedule | The upgrade schedule type. "any" applies any time on the upgrade days, "specific" uses the start and end times. Possible values are: any, specific. | Optional |
| allow_monitoring | Whether the broker reports monitoring metrics. Possible values are: true, false. | Optional |
| ssh_enabled | Whether SSH access to the broker is enabled. Possible values are: true, false. | Optional |
| ssh_keys | A comma-separated list of authorized SSH public keys. Each key starts with ssh-rsa, ssh-ed25519, ssh-dss, or ecdsa-sha2-. | Optional |
| welcome_message | The SSH login banner. | Optional |
| ssl_certificate | The PEM-encoded SSL server certificate text. | Optional |
| ssl_certificate_entry_id | The War Room file entry ID of the PEM-encoded SSL server certificate. | Optional |
| ssl_key | The PEM-encoded SSL private key text. | Optional |
| ssl_key_entry_id | The War Room file entry ID of the PEM-encoded SSL private key. | Optional |
| ssl_certificate_file_name | The display name of the SSL certificate file. | Optional |
| ssl_key_file_name | The display name of the SSL key file. | Optional |
| custom_ca_certificate | The PEM-encoded custom trusted CA certificate text. | Optional |
| custom_ca_certificate_entry_id | The War Room file entry ID of the PEM-encoded custom trusted CA certificate. | Optional |
| custom_ca_name | The display name of the custom trusted CA certificate. | Optional |
| custom_ca_details | The free-form description of the custom trusted CA certificate. | Optional |
| broker_ui_password | The new broker web UI admin password. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Action.device_id | String | The broker device ID the action was submitted for. |
| PaloAltoNetworksBroker.Action.action_id | String | The ID of the asynchronous action. |

#### Command example

```!broker-tenant-vm-update device_ids=ABC-123 fqdn=broker-01.example.com ntp_servers="pool.ntp.org,time.example.com" auto_upgrade=true upgrade_days="Saturday,Sunday" upgrade_start_time=22:00 upgrade_end_time=02:00 upgrade_timezone=UTC upgrade_schedule=specific```

### broker-tenant-vm-delete

***
Removes one or more brokers from the tenant. The broker is not uninstalled from its host.

#### Base Command

`broker-tenant-vm-delete`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs to remove. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-tenant-vm-delete device_ids=ABC-123```

### broker-tenant-vm-reboot

***
Reboots one or more brokers. Returns the action ID right away.

#### Base Command

`broker-tenant-vm-reboot`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs to reboot. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Action.device_id | String | The broker device ID the action was submitted for. |
| PaloAltoNetworksBroker.Action.action_id | String | The ID of the asynchronous action. |

#### Command example

```!broker-tenant-vm-reboot device_ids=ABC-123```

### broker-tenant-vm-shutdown

***
Shuts down one or more brokers. Returns the action ID right away.

#### Base Command

`broker-tenant-vm-shutdown`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs to shut down. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Action.device_id | String | The broker device ID the action was submitted for. |
| PaloAltoNetworksBroker.Action.action_id | String | The ID of the asynchronous action. |

#### Command example

```!broker-tenant-vm-shutdown device_ids=ABC-123```

### broker-tenant-vm-upgrade

***
Upgrades one or more brokers to the latest available version. Returns the action ID right away.

#### Base Command

`broker-tenant-vm-upgrade`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs to upgrade. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Action.device_id | String | The broker device ID the action was submitted for. |
| PaloAltoNetworksBroker.Action.action_id | String | The ID of the asynchronous action. |

#### Command example

```!broker-tenant-vm-upgrade device_ids=ABC-123,ABC-456```

### broker-tenant-registration-token-create

***
Creates a Broker VM registration token for a new broker installation.

#### Base Command

`broker-tenant-registration-token-create`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.RegistrationToken.token | String | The registration token to pass to broker-appliance-register. |

#### Command example

```!broker-tenant-registration-token-create```

### broker-tenant-action-status-get

***
Gets the status of asynchronous broker actions.

#### Base Command

`broker-tenant-action-status-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| action_ids | A comma-separated list of action IDs returned by the update, reboot, shutdown, or upgrade commands. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Action.action_id | String | The ID of the asynchronous action. |
| PaloAltoNetworksBroker.Action.status | String | The action status (SUBMITTED, IN_PROGRESS, COMPLETED, UP_TO_DATE, FAILED, or NOT_AVAILABLE). |

#### Command example

```!broker-tenant-action-status-get action_ids=test-id-001```

### broker-tenant-install-image-get

***
Gets a signed download link for a Broker VM installation image.

#### Base Command

`broker-tenant-install-image-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| image_type | The hypervisor format of the installation image. Possible values are: OVA, QCOW2, VHD, VHD_AZURE, VMDK. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.InstallImage.image_type | String | The hypervisor format of the installation image. |
| PaloAltoNetworksBroker.InstallImage.download_url | String | The short-lived signed URL for downloading the image. |
| PaloAltoNetworksBroker.InstallImage.file_name | String | The suggested file name for the download. |
| PaloAltoNetworksBroker.InstallImage.version | String | The Broker VM platform version of the image. |

#### Command example

```!broker-tenant-install-image-get image_type=OVA```

### broker-tenant-log-bundle-generate

***
Requests a log bundle from one or more brokers.

#### Base Command

`broker-tenant-log-bundle-generate`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.LogBundle.device_id | String | The broker device ID. |
| PaloAltoNetworksBroker.LogBundle.code | String | The request result (LogRequestSubmitted or LogRequestAlreadyInProgress). |

#### Command example

```!broker-tenant-log-bundle-generate device_ids=ABC-123```

### broker-tenant-log-bundle-status-get

***
Gets the status of the latest log bundle request of one or more brokers.

#### Base Command

`broker-tenant-log-bundle-status-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.LogBundle.device_id | String | The broker device ID. |
| PaloAltoNetworksBroker.LogBundle.code | String | The log bundle status code (LogRequestInProgress, LogRequestSucceeded, LogRequestTimedout, or LogBundleCollectionInVMFailed). |
| PaloAltoNetworksBroker.LogBundle.status | Boolean | Whether the log bundle is ready for download. |
| PaloAltoNetworksBroker.LogBundle.log_collection_time | Number | The time the broker finished collecting the bundle, as epoch milliseconds (for example, 1779013268000). |
| PaloAltoNetworksBroker.LogBundle.bundle_id | String | The identifier of the collected bundle. |

#### Command example

```!broker-tenant-log-bundle-status-get device_ids=ABC-123```

### broker-tenant-log-bundle-download

***
Downloads the latest log bundle of one or more brokers to the War Room.

#### Base Command

`broker-tenant-log-bundle-download`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-tenant-log-bundle-download device_ids=ABC-123```

### broker-tenant-applet-get

***
Gets the configuration and status of an applet on one or more brokers.

#### Base Command

`broker-tenant-applet-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |
| applet_name | The applet name. Possible values are: syslog, kafka, db, ftp, file, csv, wec, netflow, network_mapper, local_agent_settings. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Applet.device_id | String | The broker device ID. |
| PaloAltoNetworksBroker.Applet.applet | String | The applet name. |
| PaloAltoNetworksBroker.Applet.subscription_manager_url | String | The URL Windows hosts use to subscribe to the WEC collector (wec applet). |
| PaloAltoNetworksBroker.Applet.min_tls_ver | String | The minimum TLS version (wec applet). |
| PaloAltoNetworksBroker.Applet.collected_events | Unknown | The collected Windows event subscriptions (wec applet). |
| PaloAltoNetworksBroker.Applet.syslog_data_sources | Unknown | The syslog data sources (syslog applet). |
| PaloAltoNetworksBroker.Applet.kafka_connection | Unknown | The Kafka connections (kafka applet). |
| PaloAltoNetworksBroker.Applet.database_connection | Unknown | The database connections (db applet). |
| PaloAltoNetworksBroker.Applet.mssql_supported_authentication_methods | String | The MSSQL authentication methods the broker supports (db applet). |
| PaloAltoNetworksBroker.Applet.ftp_connection | Unknown | The FTP, SFTP, and FTPS connections (ftp applet). |
| PaloAltoNetworksBroker.Applet.shared_folder_connection | Unknown | The shared folder connections (file applet). |
| PaloAltoNetworksBroker.Applet.csv_parameters | Unknown | The mounted folders and monitored CSV files (csv applet). |
| PaloAltoNetworksBroker.Applet.netflow_data_sources | Unknown | The NetFlow data sources (netflow applet). |
| PaloAltoNetworksBroker.Applet.network_mapper_parameters | Unknown | The scanner configuration (network_mapper applet). |
| PaloAltoNetworksBroker.Applet.proxy | Unknown | The local agent proxy configuration (local_agent_settings applet). |
| PaloAltoNetworksBroker.Applet.caching | Boolean | Whether local agent caching is enabled (local_agent_settings applet). |

#### Command example

```!broker-tenant-applet-get device_ids=ABC-123 applet_name=syslog```

### broker-tenant-applet-update

***
Replaces the configuration of an active applet on one or more brokers.

#### Base Command

`broker-tenant-applet-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |
| applet_name | The applet name. Possible values are: syslog, kafka, db, ftp, file, csv, wec, netflow, network_mapper, local_agent_settings. | Required |
| config_json | The applet configuration payload as JSON, in the format the Broker VM tenant-side API documents for this applet. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-tenant-applet-update device_ids=ABC-123 applet_name=syslog config_json=`{"syslog_data_sources":[{"protocol":"tcp","port":"601","network_settings":[{"source_network":"192.0.2.0/24","format":"CEF","vendor":"auto","product":"auto"}]}]}````

### broker-tenant-applet-activate

***
Activates an applet with a configuration on one or more brokers.

#### Base Command

`broker-tenant-applet-activate`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |
| applet_name | The applet name. Possible values are: syslog, kafka, db, ftp, file, csv, wec, netflow, network_mapper, local_agent_settings. | Required |
| config_json | The applet configuration payload as JSON, in the format the Broker VM tenant-side API documents for this applet. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-tenant-applet-activate device_ids=ABC-123 applet_name=syslog config_json=`{"syslog_data_sources":[{"protocol":"udp","port":"514","network_settings":[{"source_network":"Any","format":"auto","vendor":"auto","product":"auto"}]}]}````

### broker-tenant-applet-deactivate

***
Deactivates an applet on one or more brokers.

#### Base Command

`broker-tenant-applet-deactivate`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |
| applet_name | The applet name. Possible values are: syslog, kafka, db, ftp, file, csv, wec, netflow, network_mapper, local_agent_settings. | Required |
| save_config | Whether to keep the applet configuration for later reactivation. Possible values are: true, false. Default is true. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-tenant-applet-deactivate device_ids=ABC-123 applet_name=syslog save_config=false```

### broker-tenant-wef-certificate-download

***
Downloads the WEF client certificate of one or more brokers to the War Room as a PFX file.

#### Base Command

`broker-tenant-wef-certificate-download`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |
| password | The PFX export password. Must be at least 5 characters long and contain a special character. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-tenant-wef-certificate-download device_ids=ABC-123 password="Example-Pfx-Passw0rd!"```

### broker-tenant-network-mapper-scan-run

***
Starts a Network Mapper scan now on one or more brokers.

#### Base Command

`broker-tenant-network-mapper-scan-run`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_ids | A comma-separated list of broker device IDs. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-tenant-network-mapper-scan-run device_ids=ABC-123```

### broker-tenant-vm-backup

***
Backs up the full configuration of a broker (broker settings and the settings of every active applet) to a JSON file in the War Room. Use the file with broker-tenant-vm-restore. Passwords, private keys, and certificate files are not returned by the API and are not in the file.

#### Base Command

`broker-tenant-vm-backup`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| device_id | The device ID of the broker to back up. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Backup.device_id | String | The device ID of the backed-up broker. |
| PaloAltoNetworksBroker.Backup.device_name | String | The name of the backed-up broker. |
| PaloAltoNetworksBroker.Backup.file_name | String | The name of the backup file. |
| PaloAltoNetworksBroker.Backup.applets | String | The applets whose settings are in the backup. |
| PaloAltoNetworksBroker.Backup.skipped_applets | String | The active applets that cannot be backed up, by display name (for example, DSPM Database). |
| PaloAltoNetworksBroker.Backup.failed_applets.applet | String | The applet whose settings could not be read. |
| PaloAltoNetworksBroker.Backup.failed_applets.error | String | The error returned for the applet. |
| File.Name | String | The file name. |
| File.EntryID | String | The War Room entry ID of the file. |
| File.Size | Number | The file size in bytes. |
| File.SHA256 | String | The SHA256 hash of the file. |
| File.Type | String | The file type. |

#### Command example

```!broker-tenant-vm-backup device_id=C3D4E5F6```

#### Context Example

```json
{
    "PaloAltoNetworksBroker": {
        "Backup": {
            "device_id": "C3D4E5F6",
            "device_name": "broker-kvm-01",
            "file_name": "broker_backup_C3D4E5F6_20261228T093000Z.json",
            "applets": [
                "db",
                "wec"
            ],
            "skipped_applets": [
                "DSPM Database"
            ],
            "failed_applets": []
        }
    }
}
```

#### Human Readable Output

>### Broker Backup
>
>|Device ID|Name|File|Applets|Skipped Applets|
>|---|---|---|---|---|
>| C3D4E5F6 | broker-kvm-01 | broker_backup_C3D4E5F6_20261228T093000Z.json | db, wec | DSPM Database |

### broker-tenant-vm-restore

***
Restores broker settings, applet settings, or both from a broker-tenant-vm-backup file, onto the same broker or onto another one. Applets that are not active on the target are activated. Certificates, the proxy password, and applet passwords and keys are not in the backup; the results list the applet fields to set again.

#### Base Command

`broker-tenant-vm-restore`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| backup_entry_id | The War Room entry ID of the backup file. | Required |
| device_id | The device ID of the broker to restore onto. Default is the broker the backup was taken from. | Optional |
| restore_scope | The scope of the settings to restore. Possible values are: both, broker_settings, applet_settings. Default is both. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.Restore.device_id | String | The device ID of the broker restored onto. |
| PaloAltoNetworksBroker.Restore.action_id | String | The action ID of the broker settings change. Use it with broker-tenant-action-status-get. |
| PaloAltoNetworksBroker.Restore.applets.applet | String | The applet name. |
| PaloAltoNetworksBroker.Restore.applets.operation | String | The operation used to apply the applet settings (update or activate). |
| PaloAltoNetworksBroker.Restore.applets.status | String | The status the API returned for the applet. |
| PaloAltoNetworksBroker.Restore.applets.error | String | The error, when the applet could not be restored. |
| PaloAltoNetworksBroker.Restore.applets.fields_to_reenter | String | The applet fields that hold a password or key and must be set again. |

#### Command example

```!broker-tenant-vm-restore backup_entry_id=123@abc device_id=D4E5F6A7```

#### Context Example

```json
{
    "PaloAltoNetworksBroker": {
        "Restore": {
            "device_id": "D4E5F6A7",
            "action_id": "e5f5f126-a187-4586-806a-63a08ecbbd91",
            "applets": [
                {
                    "applet": "db",
                    "operation": "update",
                    "status": "updating",
                    "error": null,
                    "fields_to_reenter": "password"
                },
                {
                    "applet": "wec",
                    "operation": "activate",
                    "status": "activating",
                    "error": null,
                    "fields_to_reenter": null
                }
            ]
        }
    }
}
```

#### Human Readable Output

>### Broker Restore
>
>|Item|Operation|Result|Action ID|Fields To Re-enter|
>|---|---|---|---|---|
>| Broker settings | update | Accepted | e5f5f126-a187-4586-806a-63a08ecbbd91 |  |
>| Applet db | update | updating |  | password |
>| Applet wec | activate | activating |  |  |
>
>SSL and trusted CA certificates, the proxy password, and applet passwords and keys are not in the backup. Set them again where needed.

### broker-tenant-applet-replicate

***
Copies the full configuration of one or more applets from a source broker to one or more target brokers, addressed by device name. An applet that is active on a target has its configuration replaced; an applet that is not active is activated with the same configuration. Applet passwords and keys are not returned by the API; the results list the fields to set again.

#### Base Command

`broker-tenant-applet-replicate`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| source_device_name | The device name of the broker to copy from. | Required |
| target_device_names | A comma-separated list of device names of the brokers to copy to. | Required |
| applet_names | A comma-separated list of the applets to copy. Default is every applet active on the source broker. Possible values are: syslog, kafka, db, ftp, file, csv, wec, netflow, network_mapper, local_agent_settings. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.AppletReplication.source_device_id | String | The device ID of the source broker. |
| PaloAltoNetworksBroker.AppletReplication.target_device_name | String | The device name of the target broker. |
| PaloAltoNetworksBroker.AppletReplication.target_device_id | String | The device ID of the target broker. |
| PaloAltoNetworksBroker.AppletReplication.applet | String | The applet name. |
| PaloAltoNetworksBroker.AppletReplication.operation | String | The operation used to apply the configuration (update or activate). |
| PaloAltoNetworksBroker.AppletReplication.status | String | The status the API returned. |
| PaloAltoNetworksBroker.AppletReplication.fields_to_reenter | String | The applet fields that hold a password or key and must be set again on the target. |

#### Command example

```!broker-tenant-applet-replicate source_device_name=broker-kvm-01 target_device_names=broker-kvm-02```

#### Context Example

```json
{
    "PaloAltoNetworksBroker": {
        "AppletReplication": [
            {
                "source_device_id": "C3D4E5F6",
                "target_device_name": "broker-kvm-02",
                "target_device_id": "D4E5F6A7",
                "applet": "db",
                "operation": "update",
                "status": "updating",
                "error": null,
                "fields_to_reenter": "password"
            },
            {
                "source_device_id": "C3D4E5F6",
                "target_device_name": "broker-kvm-02",
                "target_device_id": "D4E5F6A7",
                "applet": "wec",
                "operation": "activate",
                "status": "activating",
                "error": null,
                "fields_to_reenter": null
            }
        ]
    }
}
```

#### Human Readable Output

>### Applet Replication from broker-kvm-01
>
>|Target|Applet|Operation|Result|Fields To Re-enter|
>|---|---|---|---|---|
>| broker-kvm-02 | db | update | updating | password |
>| broker-kvm-02 | wec | activate | activating |  |

### broker-appliance-initial-password-reset

***
Replaces the factory admin password of one or more brokers. Does not use the default admin password from the integration settings.

#### Base Command

`broker-appliance-initial-password-reset`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| current_password | The factory admin password. | Required |
| new_password | The new admin password. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-initial-password-reset broker_addresses=broker-01.example.com current_password="Example-Factory-Passw0rd!" new_password="Example-New-Passw0rd!"```

### broker-appliance-token-create

***
Gets a 10-minute access token from one or more brokers. The token is shown in the War Room. Other appliance commands sign in by themselves; use this command to check the admin password, or to get a token for manual API calls or for commands run with get_token=false.

#### Base Command

`broker-appliance-token-create`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.ApplianceToken.broker_address | String | The broker address. |
| PaloAltoNetworksBroker.ApplianceToken.api_key | String | The 10-minute access token. |

#### Command example

```!broker-appliance-token-create broker_addresses=broker-01.example.com```

### broker-appliance-register

***
Registers one or more brokers to a Cortex tenant.

#### Base Command

`broker-appliance-register`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |
| registration_token | The registration token from broker-tenant-registration-token-create. | Required |
| enforced | Whether to take over a broker registered to another tenant. This unregisters the broker and discards its cached logs unless keep_persistence is true. Possible values are: true, false. Default is false. | Optional |
| keep_persistence | Whether to keep the broker's cached logs during an enforced takeover. Possible values are: true, false. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| PaloAltoNetworksBroker.ApplianceRegistration.broker_address | String | The broker address. |
| PaloAltoNetworksBroker.ApplianceRegistration.device_id | String | The device ID the broker is known by in the tenant inventory. |

#### Command example

```!broker-appliance-register broker_addresses=broker-01.example.com,broker-02.example.com registration_token=test-id-001 enforced=false keep_persistence=false```

### broker-appliance-log-bundle-download

***
Downloads the local log bundle of one or more brokers to the War Room.

#### Base Command

`broker-appliance-log-bundle-download`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-log-bundle-download broker_addresses=broker-01.example.com```

### broker-appliance-network-interface-update

***
Configures or disables a network interface on one or more brokers, through the on-appliance API (the brokers themselves, not the Cortex tenant). WARNING: a wrong configuration can make a broker unreachable, and console recovery may be required.

#### Base Command

`broker-appliance-network-interface-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |
| interface_name | The interface name (for example, eth1). | Required |
| interface_type | The interface mode. Static mode requires address and netmask. Possible values are: dhcp, static, disabled. | Required |
| address | The IPv4 address of the interface. | Optional |
| netmask | The IPv4 netmask of the interface. | Optional |
| gateway | The default gateway of the interface. | Optional |
| dns_servers | A comma-separated list of up to 8 DNS servers. | Optional |
| is_admin | Whether this interface serves the broker admin UI. Possible values are: true, false. Default is false. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-network-interface-update broker_addresses=broker-01.example.com interface_name=eth1 interface_type=static address=192.0.2.42 netmask=255.255.255.0 gateway=192.0.2.1 dns_servers=192.0.2.53 is_admin=false```

### broker-appliance-internal-subnet-update

***
Sets the internal subnet of one or more brokers. The broker is unavailable for 30-60 seconds while its services restart.

#### Base Command

`broker-appliance-internal-subnet-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |
| docker_subnet | The parent address pool CIDR (for example, 172.20.0.0/18). | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-internal-subnet-update broker_addresses=broker-01.example.com docker_subnet=172.20.0.0/18```

### broker-appliance-proxy-update

***
Configures the outbound proxy of one or more brokers.

#### Base Command

`broker-appliance-proxy-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |
| proxy_type | The proxy protocol. "none" disables the proxy. Possible values are: http, socks4, socks5, none. | Required |
| proxy_host | The proxy host. Required when proxy_type is not none. | Optional |
| proxy_port | The proxy port (1-65535). Required when proxy_type is not none. | Optional |
| proxy_user | The proxy username. If empty, no username is sent. | Optional |
| proxy_password | The proxy password. If empty and clear_proxy_password is false, the stored password is kept. | Optional |
| clear_proxy_password | Whether to clear the stored proxy password. Possible values are: true, false. Default is false. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-proxy-update broker_addresses=broker-01.example.com proxy_type=http proxy_host=proxy.example.com proxy_port=3128 proxy_user=broker-svc```

### broker-appliance-ntp-update

***
Replaces the NTP servers of one or more brokers.

#### Base Command

`broker-appliance-ntp-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |
| ntp_servers | A comma-separated list of 1 to 10 NTP server hostnames or IP addresses. | Required |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-ntp-update broker_addresses=broker-01.example.com,broker-02.example.com ntp_servers="pool.ntp.org,time.example.com"```

### broker-appliance-ssl-certificate-update

***
Installs a custom SSL serving certificate on one or more brokers. The certificate and the key are each required, as pasted text or as a War Room file entry ID.

#### Base Command

`broker-appliance-ssl-certificate-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |
| ssl_certificate | The PEM-encoded certificate chain text. | Optional |
| ssl_certificate_entry_id | The War Room file entry ID of the PEM-encoded certificate chain. | Optional |
| ssl_key | The PEM-encoded private key text. | Optional |
| ssl_key_entry_id | The War Room file entry ID of the PEM-encoded private key. | Optional |
| ssl_key_name | The display name of the certificate (up to 128 characters). | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-ssl-certificate-update broker_addresses=broker-01.example.com ssl_certificate_entry_id=12345@abc ssl_key_entry_id=12346@abc ssl_key_name=custom-broker-cert```

### broker-appliance-trusted-ca-update

***
Installs a custom trusted CA bundle on one or more brokers. The CA bundle is required, as pasted text or as a War Room file entry ID.

#### Base Command

`broker-appliance-trusted-ca-update`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| broker_addresses | A comma-separated list of broker addresses with their port, for example `https://192.0.2.10:4443`. When an address has no scheme, `https://` is added. | Required |
| admin_password | The broker admin password. Overrides the Default Broker Admin Password setting. Not used when get_token is false. | Optional |
| get_token | Whether to sign in to each broker with the admin password before the action. When false, the command uses access_token instead. Possible values are: true, false. Default is true. | Optional |
| access_token | A 10-minute access token from broker-appliance-token-create. Required when get_token is false. | Optional |
| ca_bundle | The PEM-encoded CA bundle text. | Optional |
| ca_bundle_entry_id | The War Room file entry ID of the PEM-encoded CA bundle. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!broker-appliance-trusted-ca-update broker_addresses=broker-01.example.com ca_bundle_entry_id=12347@abc```

## Known Limitations

- The **Test** button checks the tenant connection only.
- On each broker, the password reset and token endpoints allow 5 calls per minute per source IP, and the network configuration endpoints allow 1 call per second.
- `broker-appliance-token-create` shows the access token in the War Room, where anyone who sees it can use it for up to 10 minutes.
- A wrong configuration in `broker-appliance-network-interface-update` can make a broker unreachable, and console recovery may be required.
