Daily Jev Marketplace assessment with recursive mandatory dependency planning, optional ContentPackInstaller execution, verified versions, and deduplicated issues for evidenced breaking impact. Held, unresolved or failed updates get one deduplicated manual-review case each. After a completed run, this playbook closes only the investigation created for that run; review cases stay open.

This playbook is available in Cortex XSIAM only.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

* TypeSafe Jev - Marketplace Release Analysis

### Integrations

* TypeSafe Jev
* Core REST API

### Scripts

* DeleteContext
* TypeSafeJevMarketplaceAssessment

### Commands

* jev-evaluate
* closeInvestigation

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| DryRun | Run without installing packs or creating, updating, or closing cases. Set to false only after reviewing the playbook behavior in your environment. | true | Optional |
| AutoInstallUpdates | Install approved Marketplace pack updates. Defaults to false so DryRun=false can create validation issues and review cases without installing packs. Installation also requires DryRun=false. | false | Optional |
| CoreInstance | Core REST API integration instance name. An explicit instance prevents tenant inventory or state-changing requests from being sent to multiple instances. |  | Required |
| JevModel | TypeSafe Jev model alias used for Marketplace release judgments. | jev-1.13.0 | Optional |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| TypeSafeJevMarketplace.Snapshot | Installed packs, newer releases, dependencies, and enabled integrations. | Unknown |
| TypeSafeJevMarketplace.ReviewPlan | Immutable evidence batches sent to Jev. | Unknown |
| TypeSafeJevMarketplace.Assessment | Validated release decisions and hold reasons. | Unknown |
| TypeSafeJevMarketplace.Routing | Validation issue routing results. | Unknown |
| TypeSafeJevMarketplace.Installation | Installed, held, failed, and already-current packs. | Unknown |
| TypeSafeJevMarketplace.Review | Review issues created or retained for held or failed updates. | Unknown |

## Playbook Image

---

![TypeSafe Jev - Marketplace Daily Assessment](../doc_files/TypeSafe_Jev_-_Marketplace_Daily_Assessment.png)

## Prerequisites

- Configure and enable a **TypeSafe Jev** integration instance.
- Configure and enable a dedicated **Core REST API** integration instance for this job. The API key needs Marketplace View for inventory, Marketplace View/Edit to install packs, Integrations View to read enabled instances, and permission to create and update issues and cases. The minimum predefined role that covers pack installation is **Security Engineer**.
- Test the workflow with `DryRun=true` before enabling case changes or installation.

## Workflow

1. Clear Marketplace results left by an earlier run in this investigation.
2. Collect installed pack versions and enabled integration instances.
3. Resolve newer releases and recursive mandatory dependencies.
4. Send release evidence to Jev in bounded batches.
5. Validate that each Jev judgment maps to the supplied release evidence.
6. Hold uncertain, unsupported, or potentially affected updates for review. Jev can add a hold but cannot clear one.
7. When `DryRun=false`, create validation issues for confirmed affected releases.
8. Install approved updates only when `DryRun=false` and `AutoInstallUpdates=true`, then verify exact versions.
9. If the install task fails, record the failure so review cases can still be created.
10. Create or update one review case per held or failed pack version.
11. Close only this run's investigation. Review cases remain open.

The playbook does not treat a Jev answer as direct authorization. Installation and case handling are controlled by deterministic checks in the `TypeSafeJevMarketplaceAssessment` automation. Publisher-marked breaking releases are never installed automatically.

## Data sent to TypeSafe Jev

The playbook sends release notes, breaking-change notes, pack IDs and versions, publisher breaking-change flags, and coverage metadata to the configured TypeSafe Jev API. For each pack being assessed, the evidence includes mapped enabled integration instance names, IDs, brands, display labels, and pack mappings. It also includes the count of unmapped components.

This data is sent when there are releases to assess, including with `DryRun=true`. Dry run prevents pack installations and case changes; it does not prevent requests to TypeSafe Jev.

## Test commands

Collect a read-only tenant snapshot:

```text
!TypeSafeJevMarketplaceAssessment action=collect core_instance="Core REST API instance name"
```

Inspect one pack without changing it:

```text
!TypeSafeJevMarketplaceAssessment action=pack_detail pack=TypeSafeJev core_instance="Core REST API instance name"
```

Run the full playbook from the playbook editor with `DryRun=true`. Review `TypeSafeJevMarketplace.Assessment`, `TypeSafeJevMarketplace.Installation`, and `TypeSafeJevMarketplace.Review` before running with `DryRun=false`. Leave `AutoInstallUpdates=false` until you intend to install approved updates.
