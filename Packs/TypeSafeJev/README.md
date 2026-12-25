# TypeSafe Jev

The TypeSafe Jev pack provides Cortex XSOAR and Cortex XSIAM content for
probability-bearing judgments in security playbooks. It includes the TypeSafe
Jev integration, its configuration and command documentation, examples, and
unit tests.

The pack also includes the **TypeSafe Jev - Marketplace Daily Assessment**
playbook. It inventories installed Marketplace packs, reviews newer release
evidence with Jev, resolves mandatory dependencies, and routes uncertain or
potentially breaking updates to manual review. The playbook starts in dry-run
mode (`DryRun=true`) and does not change packs or cases unless `DryRun` is
explicitly set to `false`. Pack installation also requires
`AutoInstallUpdates=true`; that input defaults to `false`, so a non-dry-run
can create validation issues and review cases without installing packs. The
playbook still sends release evidence, including mapped enabled integration
instance names, IDs, and brands, to TypeSafe Jev in dry run. For approved
releases it delegates installation to the maintained
`CommonScripts` `ContentPackInstaller` automation and verifies the installed
version. Existing Cortex XSOAR content update notifications remain useful for
basic release awareness.

The Marketplace assessment playbooks and the
`TypeSafeJevMarketplaceAssessment` automation are available in Cortex XSIAM
only (`marketplaces: marketplacev2, platform` and `supportedModules: xsiam`).
The TypeSafe Jev integration remains available in Cortex XSOAR and Cortex
XSIAM. Cortex REST API and Common Scripts are optional pack dependencies so
XSOAR users of the integration are not required to install Cortex REST API.
The Marketplace playbooks still require a dedicated Core REST API instance
and `ContentPackInstaller`.

The Core REST API instance used by `CoreInstance` needs Marketplace View for
inventory, Marketplace View/Edit to install packs, Integrations View to read
enabled instances, and permission to create and update issues and cases. The
minimum predefined role that covers pack installation is **Security Engineer**.
Use a dedicated Core REST API instance and API key for this job.

The integration exposes five commands:

- `jev-evaluate` evaluates multiple typed questions in one request.
- `jev-noul` evaluates a focused yes/no judgment.
- `jev-choice` selects an option from a defined set.
- `jev-score` scores a state against ordered levels.
- `jev-list-models` lists available TypeSafe model aliases.

Use explicit thresholds and route uncertain or high-impact decisions to an
analyst. Review your organization's data-handling requirements before sending
incident evidence or other sensitive content to the TypeSafe API.

For setup, workflow details, and test commands, see the
[Marketplace assessment playbook documentation](Playbooks/playbook-TypeSafe_Jev_-_Marketplace_Daily_Assessment_README.md).
