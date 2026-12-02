The script matches a vendor or product against an asset inventory and reports which assets are exposed to a vulnerability (below the fixed build and, optionally, with the triggering configuration present).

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
| vendor | Vendor name, for example Citrix. Matched as a whole word against the asset's vendor field. When a product is also given, both must match. |  | No |
| product | Product name, for example NetScaler. Matched as a whole word against the asset's product field. Provide a product, a vendor or both. |  | No |
| fixed_versions | A comma-separated list of fixed builds, one per branch, for example 14.1-73.41,13.1-64.28. |  | No |
| precondition | Asset field that must be true for the asset to be exposed, for example saml_configured. |  | No |
| inventory_json | JSON list of assets (name, vendor, product, version, internet_facing, plus any precondition field), for example from a CMDB export or a Cortex asset query. |  | Yes |

## Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| KOAT.Exposure.Matched | Assets matching the vendor or product. | number |
| KOAT.Exposure.ExposedCount | Matching assets that are exposed. | number |
| KOAT.Exposure.ReviewCount | Matching assets that could not be assessed (no fixed build for their branch, or the precondition field is missing), so they cannot be ruled out. | number |
| KOAT.Exposure.InternetFacingExposed | Exposed assets that are internet facing. | number |
| KOAT.Exposure.Assets | Matching assets with status and reason. | unknown |
