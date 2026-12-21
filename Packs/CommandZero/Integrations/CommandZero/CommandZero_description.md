## Command Zero

Use this integration to submit alerts to Command Zero for automated investigation, write the findings to the War Room, and run Command Zero response actions.

### Get an API key

1. In the Command Zero console, go to **Settings** > **Applications**.
2. Create an application for Cortex, or select an existing one, and issue an API key for it. Keys start with `c0.`.
3. Copy the key when it is shown. It cannot be displayed again.

The API key can perform only the actions allowed by the application's role:

| Use | Role the key needs |
| --- | --- |
| Investigate alerts (**Command Zero - Investigate Alert**), sync business context (**Command Zero - Sync Business Context**), and the list and get commands | Investigator |
| Run response actions (**cmdzero-remediation-create**, **Command Zero - Investigate and Respond**, **Command Zero - Coordinated Response**) | Responder |

A key without response-action rights is enough for the investigate-only and business-context playbooks. If such a key is used to request a response action, Command Zero refuses it, and the integration reports the refusal instead of failing.

### Find the Organization ID

The Organization ID is the UUID of the Command Zero organization this instance works against. It is shown in the Command Zero console next to the API key. An API key can have access to more than one organization, so enter the one you intend to use. The **Test** button checks that the key can reach it, and if it cannot, lists the organizations it can reach.

### Base URL

Leave **Base URL** at its default, `https://api.cmdzero.io/public/v1`, unless Command Zero support directs you otherwise.

Command Zero public API schema version targeted: 2026-03-12.
