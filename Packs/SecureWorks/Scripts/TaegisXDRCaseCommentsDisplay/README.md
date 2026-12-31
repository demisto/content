Dynamic section that renders tag-filtered War Room comments newest-first (author, timestamp, body). Use in place of the built-in invTimeline comments section so the latest comment shows at the top.

## Script Data

---

| **Name** | **Description** |
| --- | --- |
| Script Type | python |
| Tags | dynamic-section |
| Cortex XSOAR Version | 6.13.0 |

## Inputs

---

| **Argument Name** | **Description** |
| --- | --- |
| tags | Comma-separated War Room entry tags to display (default: xdrcomment,CommentFromTaegis). |
| debug | Whether to print the raw getEntries output (for confirming entry field names) instead of the rendered comments. |

## Outputs

---

There are no outputs for this script.
