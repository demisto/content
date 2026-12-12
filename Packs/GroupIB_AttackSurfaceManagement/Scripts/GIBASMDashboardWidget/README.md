Renders the Group-IB ASM security score (0 to 10, the lower the worse), its trend and when ASM
gave it, as a Markdown text widget: one company as a large figure, several companies as a table
with the worst score first.

The score comes from the ASM dashboard-scores endpoint (`gibasm-get-dashboard-scores`), so it
reflects the whole external attack surface, including issues that were never ingested or that
the SOC has already closed locally.

The script installs on Cortex XSOAR only, as the widget and the dashboard that run it do.

## Behavior

1. Resolves the companies to report on: the `company_id` argument when set (that company
   alone, without a lookup), otherwise every active company that `gibasm-list-companies`
   returns, ordered by name (equal names by ID), ten at most. A script cannot read an
   instance's **Company IDs**, so the companies come from the API. A company two instances
   both return is reported on once.
2. Runs `gibasm-get-dashboard-scores` for each company on the instance named by `instance`.
   Without `instance`, it runs on the instance that returned the company, or on every enabled
   instance when `company_id` is set. It reads the `GIBASM.DashboardScore` context entry. The
   command is run without dates, so the API default applies: the current score and its change
   against the previous score. The dashboard date range does not apply.

   ASM computes the score when it is requested, which can take minutes, and a dashboard renders the
   widget each time it is shown or refreshed. The command therefore runs with `max_age`: the
   instance answers from the score it kept for the company while its last request is younger than
   `max_age`, whether ASM answered it, is still computing it or failed, and asks ASM again after
   that, or sooner when that request failed and the render can wait at least twice as long as that
   request did and at least a minute longer. When the instance keeps no score for a company whose
   last request is still running or failed, it answers that no request went out, and the render goes
   on to the next company. A render keeps to `time_budget`: each request waits for ASM only as long
   as the budget leaves once every company still to read has its share, and once the budget is
   spent, or a request of the render has failed, the remaining companies show the score the instance
   kept, without a request. When several instances return a score for one company, the one ASM gave
   last is shown.
3. Renders the result. One company: the score as a second-level heading, `## 6.4 / 10`, and
   underneath the trend with its arrow (`↑ improving`, `→ stable`, `↓ declining`), the
   change against the previous score and, when the widget discovered the company, its name,
   then `As of YYYY-MM-DD HH:MM UTC.`, when ASM gave the score. Several companies: a table with the
   columns Company, Score, Trend, Change and As of, the lowest score first, a company without a
   score last; when the account has more than ten active companies the table ends with how many
   are not shown. A score ASM did not refresh at the latest request is marked, in the figure
   (`; ASM did not answer the latest request`) or with `*` in the table. A score, a change or a
   trend the `GIBASM.DashboardScore` entry does not carry renders as `-`.

Every render of the dashboard costs one `gibasm-list-companies` call, and a scoring request to ASM
per company once its last request is older than `max_age`, or sooner after a failed request when the
render can wait at least twice as long as that request did and at least a minute longer, against an
API that takes one request a second; that is why the widget stops at ten companies. On a
multi-company account, set `company_id` to report on one company and save the lookup.

When ASM takes longer to compute a score than a render can wait, no render obtains one. Keep
the scores current outside the dashboard instead: run the `Group-IB ASM - Refresh Security
Scores` playbook from a recurring job. With the playbook's defaults, `Timeout` 900 and
`TimeBudget` 1800 seconds, each of its requests waits up to 15 minutes for ASM and a run keeps
to half an hour. It refreshes the scores of the companies the widget shows, and the widget then
shows them, with the time ASM gave each. Run the job every hour, as the playbook's README
describes, and renders rarely ask ASM themselves: a render still asks for a company whose last
request grew older than `max_age` before a run reached it. While the job waits for a company
the instance keeps no score for, a render shows that no request went out for that company and
asks ASM for the others.

## Inputs

| Argument | Description |
| --- | --- |
| `company_id` | Group-IB ASM company to report on. Defaults to every active company the enabled instances can reach, ten at most by name. |
| `instance` | Name of the Group-IB ASM instance to query. Set this when more than one is configured. |
| `max_age` | Minutes a company's kept score answers a render before ASM is asked again; after a failed request, a render that can wait at least twice as long as that request did and at least a minute longer asks again. Default: `60`. `0` asks ASM on every render. |
| `time_budget` | Seconds a render may spend, `50` or more; keep it a minute below the automation's timeout, three minutes unless changed. Default: `120`. |

A dashboard widget passes its `params` object to the script as its arguments. The pack's widget
ships without `params`, so on a dashboard the script lists the active companies and runs the scoring
command for each on the instance that returned it. To set an argument on a dashboard, create a
widget on this script in the Widgets Library, set the arguments there and add that widget to the
dashboard; or run the automation by hand with the arguments.

## Outputs

None. The script returns a widget entry, not context.

## Errors

A company whose score cannot be read is shown with the reason: in the figure,
`**ASM security score**: not available. REASON`, or in a list under the table,
`- No score for COMPANY: REASON`. The reason is the scoring command's error, for example that
ASM did not answer within the wait; that no request went out, because the last one for the
company is still running or failed less than `max_age` ago; or that the company was not asked in
this render because the budget ran out and no score is kept yet. Such a company hides no other
company's score.

A failure of the whole widget renders an error entry, `GIBASMDashboardWidget failed: REASON`. The
reason is one of the texts below. When the company lookup was answered with an error, the first text
is followed by `The company lookup answered: ERROR`. Without an enabled instance, Cortex XSOAR 8
answers `Unsupported Command : gibasm-list-companies , verify you have proper integration enabled to
support it`.

- ``No company could be resolved. Set the widget's `company_id` argument, or check that an enabled Group-IB Attack Surface Management instance can reach an active company.``
- `` `max_age` must be a whole number; got 'VALUE'. `` and the like, for an argument the widget
  cannot use.
- `The server did not run COMMAND: SERVER_TEXT. Check that an enabled Group-IB Attack Surface Management instance exists.` -
  the server raised an error instead of answering `gibasm-list-companies` or
  `gibasm-get-dashboard-scores`; `SERVER_TEXT` is the server's own message.
