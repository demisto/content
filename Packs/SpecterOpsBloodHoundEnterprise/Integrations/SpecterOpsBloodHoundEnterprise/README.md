This integration enables automated retrieval of attack path findings from BloodHound into Cortex XSOAR, streamlining incident creation and investigation.
This integration was integrated and tested with version 1.0.0 of SpecterOps BloodHound Enterprise.

## Configure SpecterOps BloodHound Enterprise in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| BloodHound Enterprise Domain | BloodHound Enterprise Domain URL | True |
| Token ID | BloodHound Enterprise API token ID | True |
| Token Key |  | True |
| Proxy URL |  | False |
| Proxy URL Username |  | False |
| Proxy URL Password |  | False |
| Finding Environment | The environment from which to fetch attack paths. Default is all. | False |
| Finding Category | The category of attack paths to fetch. Default is all. | False |
| Fetch incidents |  | False |
| Create indicators | When enabled, each fetch creates or updates SpecterOps User, SpecterOps Computer, and SpecterOps Group indicators for principals on newly ingested attack paths. Off by default; enable explicitly after upgrade. Previously fetched paths and existing indicators are not changed. | False |
| Incidents Fetch Interval | The interval for fetching attack paths. | False |
| Incident type |  | False |

<~PLATFORM>

## License Requirements

The following configuration parameters require one of these licenses: **Cortex XSIAM** or **Agentix**:

- Fetch incidents

</~PLATFORM>

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### bloodhound-object-id-get

***
Fetches the object ID using the object name.

#### Base Command

`bloodhound-object-id-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| object_names | The object name associated with object ID. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SpecterOpsBloodHoundEnterprise.Object.Status | string | The status of the object ID lookup \(success or error\). |
| SpecterOpsBloodHoundEnterprise.Object.Message | string | The message describing the result of the lookup. |
| SpecterOpsBloodHoundEnterprise.Object.ObjectID | string | The unique object ID of the found object. |
|  SpecterOpsBloodHoundEnterprise.Object.ObjectName | string | The name of the object that was searched. |

#### Command Example

`!bloodhound-object-id-get object_names="OBJECTNAME@example.com"`

#### Human Readable Output

| **Object Name** | **Status** | **Message** | **Object ID** |
| --- | --- | --- | --- |
| OBJECTNAME@example.com | success | Object ID found. | 12345678-1234-1234-1234-123456789abc |

### bloodhound-asset-info-get

***
Fetches asset information using the object ID.

#### Base Command

`bloodhound-asset-info-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| object_ids | The object ID to fetch asset information. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SpecterOpsBloodHoundEnterprise.Asset.Status | string | The status of the asset information fetch \(success or error\). |
| SpecterOpsBloodHoundEnterprise.Asset.Message | string | The message describing the result of the asset information fetch. |
| SpecterOpsBloodHoundEnterprise.Asset.ObjectID | string | The object ID for which asset information was fetched. |
| SpecterOpsBloodHoundEnterprise.Asset.Data | json | The raw asset data containing all asset information fields \(name, type, objectid, domain, enabled, email, and other properties\). |

#### Command Example

`!bloodhound-asset-info-get object_ids="12345678-1234-1234-1234-123456789abc,87654321-4321-4321-4321-cba987654321"`

#### Human Readable Output

| **Object ID** | **Status** | **Message** | **Raw Data** |
| --- | --- | --- | --- |
| 12345678-1234-1234-1234-123456789abc | success | Asset information retrieved successfully. | `{"name": "OBJECTNAME@example.com", "type": "User", "objectid": "12345678-1234-1234-1234-123456789abc", "domain": "example.com", "enabled": true}` |

### bloodhound-path-exist

***
Checks if a path exists between the two nodes.

#### Base Command

`bloodhound-path-exist`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| from_principal | The start node. | Optional |
| to_principal | The end node. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SpecterOpsBloodHoundEnterprise.Path.FromPrincipal | string | The start node \(from principal\) used in the path check. |
| SpecterOpsBloodHoundEnterprise.Path.ToPrincipal | string | The end node \(to principal\) used in the path check. |
| SpecterOpsBloodHoundEnterprise.Path.Status | string | The status of the path check \(success or error\). |
| SpecterOpsBloodHoundEnterprise.Path.Message | string | The message describing the result of the path check. |
| SpecterOpsBloodHoundEnterprise.Path.Data | Boolean | Whether a path exists between the nodes \(True or False\). |

#### Command Example

`!bloodhound-path-exist from_principal="12345678-1234-1234-1234-123456789abc" to_principal="87654321-4321-4321-4321-cba987654321"`

#### Human Readable Output

| **From Principal** | **To Principal** | **Status** | **Message** | **Path Exists** |
| --- | --- | --- | --- | --- |
| 12345678-1234-1234-1234-123456789abc | 87654321-4321-4321-4321-cba987654321 | success | Path exists between nodes. | True |

### bloodhound-principal-impact-get

***
Returns BloodHound Enterprise risk details, including the domain grid, or the radius target list for one principal.

#### Base Command

`bloodhound-principal-impact-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| name | Indicator value to resolve in BloodHound Enterprise. | Required |
| indicator_type | Indicator type. User, Computer, or Group. Possible values are: User, Computer, Group. | Required |
| view | risk returns the principal header, direct attack paths, and the per-domain count grid. radius returns the radius target list. Possible values are: risk, radius. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SpecterOpsBloodHoundEnterprise.Impact.Name | String | Principal name returned by BloodHound search. |
| SpecterOpsBloodHoundEnterprise.Impact.ObjectID | String | BloodHound object ID of the principal. |
| SpecterOpsBloodHoundEnterprise.Impact.PrincipalType | String | BloodHound type used for the lookup \(User, Computer, or Group\). |
| SpecterOpsBloodHoundEnterprise.Impact.View | String | Requested view, risk or radius. |
| SpecterOpsBloodHoundEnterprise.Impact.Partial | Boolean | True when paging stopped before every row was collected. |
| SpecterOpsBloodHoundEnterprise.Impact.LastUpdated | String | Entity lastseen, or lastlogontimestamp when lastseen is empty. Returned for the risk view. |
| SpecterOpsBloodHoundEnterprise.Impact.DirectAttackPaths | Unknown | Direct relationship findings for the risk view. |
| SpecterOpsBloodHoundEnterprise.Impact.DirectAttackPaths.Domain | String | Environment name of a direct attack path. |
| SpecterOpsBloodHoundEnterprise.Impact.DirectAttackPaths.AttackPath | String | Finding name of a direct attack path. |
| SpecterOpsBloodHoundEnterprise.Impact.DirectAttackPaths.Count | Number | Number of BHE relationship findings for this domain and attack path \(shown as Findings in the risk table\). |
| SpecterOpsBloodHoundEnterprise.Impact.DirectAttackPaths.EnvironmentId | String | BloodHound environment id \(domain SID\) used for graph view links. |
| SpecterOpsBloodHoundEnterprise.Impact.DirectAttackPaths.GraphViewUrl | String | Link to this finding type in the BloodHound Enterprise UI. |
| SpecterOpsBloodHoundEnterprise.Impact.AttackPathCount | Number | Number of direct relationship findings. |
| SpecterOpsBloodHoundEnterprise.Impact.TierZero | String | Yes when any direct finding is in the Tier Zero zone. |
| SpecterOpsBloodHoundEnterprise.Impact.TierZeroDomains | Unknown | Environment names of Tier Zero findings. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows | Unknown | Per-domain count grid. Returned for the risk view. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.Domain | String | Domain name for a grid row. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.T0 | String | Y when the domain has a Tier Zero finding, otherwise N. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.AP | Number | Direct attack-path count for the domain. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.OOC | Number | Outbound object control count for the domain. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.AR | Number | Admin rights count for the domain. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.RDP | Number | RDP rights count for the domain. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.DCOM | Number | DCOM rights count for the domain. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.PS | Number | PowerShell remoting count for the domain. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.SQL | Number | SQL admin count for the domain. Zero for computers and groups. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.CD | Number | Constrained delegation count for the domain. Zero for groups. |
| SpecterOpsBloodHoundEnterprise.Impact.Rows.Sess | Number | Session count for the domain. |
| SpecterOpsBloodHoundEnterprise.Impact.Categories | Unknown | Radius target blocks, one per control category with results. Returned for the radius view. |
| SpecterOpsBloodHoundEnterprise.Impact.Categories.ControlCategory | String | Control category display name, for example Admin Rights. |
| SpecterOpsBloodHoundEnterprise.Impact.Categories.Returned | Number | Total objects BloodHound reported for the control category. |
| SpecterOpsBloodHoundEnterprise.Impact.Categories.Targets | Unknown | First 100 targets for the control category. |
| SpecterOpsBloodHoundEnterprise.Impact.Categories.Targets.Name | String | Target object name. |
| SpecterOpsBloodHoundEnterprise.Impact.Categories.Targets.Type | String | Target label, for example Computer. |
| SpecterOpsBloodHoundEnterprise.Impact.Categories.Targets.Domain | String | Domain parsed from the target name. Empty when the name has no domain. |

#### Command Example

`!bloodhound-principal-impact-get name="OBJECTNAME@example.com" indicator_type="User" view="risk"`

#### Context Example

```json
{
    "SpecterOpsBloodHoundEnterprise.Impact": {
        "Name": "OBJECTNAME@example.com",
        "ObjectID": "S-1-5-21-1111111111-2222222222-3333333333-1105",
        "PrincipalType": "User",
        "View": "risk",
        "Partial": false,
        "AttackPathCount": 2,
        "TierZero": "No"
    }
}
```

#### Human Readable Output

### BloodHound principal impact

| **Name** | **Object ID** | **Principal Type** | **View** | **Partial** | **Attack Path Count** | **Tier Zero** |
| --- | --- | --- | --- | --- | --- | --- |
| OBJECTNAME@example.com | S-1-5-21-1111111111-2222222222-3333333333-1105 | User | risk | false | 2 | No |
