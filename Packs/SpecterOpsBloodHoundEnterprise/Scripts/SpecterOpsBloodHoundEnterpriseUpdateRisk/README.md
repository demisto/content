Refreshes the BloodHound Enterprise risk block on the open SpecterOps User, SpecterOps Computer, or SpecterOps Group indicator.

The script calls `bloodhound-principal-impact-get` with `view=risk` and writes the header, direct attack paths, and colored domain grid to the `bloodhoundriskdetails` indicator field. A failed lookup leaves the field unchanged. Graph links are rendered only when the URL uses `http` or `https`.

## Script Data

---

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | indicator-action-button |
| Cortex XSOAR Version | 6.10.0 |

## Dependencies

---

This script uses the following commands and scripts.

* bloodhound-principal-impact-get

## Inputs

---

There are no inputs for this script. The indicator layout passes the open indicator.

## Outputs

---

There are no context outputs for this script. The result is saved on the indicator.
