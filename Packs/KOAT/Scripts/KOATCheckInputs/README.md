The script checks that the inputs of a KOAT playbook are present and safe to put in a KOAT query (no quotes or backslashes, and a well-formed CVE ID).

## Script Data

---

| **Name** | **Description** |
| --- | --- |
| Script Type | python |
| Docker Image | demisto/python3:3.12.14.13495286 |
| Cortex Version | 8.13.0 |

## Inputs

---

| **Argument Name** | **Description** | **Default** | **Required** |
| --- | --- | --- | --- |
| cve | CVE ID to check, for example CVE-2024-3400. Empty is accepted unless it is listed in required. |  | No |
| vendor | Vendor name to check. |  | No |
| product | Product name to check. |  | No |
| entity | Threat actor, malware family or campaign name to check. |  | No |
| inventory_json | Asset inventory JSON. Only checked for being non-empty when listed in required. |  | No |
| required | A comma-separated list of the names of the arguments above that must not be empty, for example product,inventory_json. |  | No |

## Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| KOAT.Inputs.Valid | true when every required input is present and every input is safe to query, otherwise false. | string |
| KOAT.Inputs.Problem | What is wrong with the inputs. Empty when they are valid. | string |
