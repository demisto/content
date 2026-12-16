# Group-IB ASM - Refresh Security Scores

Keeps the Group-IB ASM security scores of the `GIB ASM Security Score` widget current from a
recurring job, so that dashboard renders rarely wait for Group-IB ASM. It has no manual tasks.

Group-IB ASM computes a company's dashboard score when it is requested, which can take several
minutes on a loaded platform, longer than a dashboard render can wait. The widget shows the score
the integration instance keeps for each company, and this playbook keeps it current.

## What it does

1. Checks whether the `Instance` input names an instance.
2. Runs `gibasm-refresh-dashboard-scores` on that instance. With `Instance` empty, it runs the
   command without `using`, so that it runs on every enabled instance: in a playbook task, an empty
   `using` names no instance, and the server runs nothing. The command asks Group-IB ASM for the
   dashboard scores of the companies in `CompanyIDs`, or of the active companies the instance
   reaches, the first by name, as many as `Limit`: the companies the widget shows. The companies
   never asked go first, then those whose last request was answered or is still running, then those
   whose last request failed, the oldest request first in each group, so a company Group-IB ASM
   cannot answer in time does not take every run's budget. A company whose last request is younger
   than `MaxAge` is held, unless that request failed and the new one can wait at least twice as long
   as that request did and at least a minute longer; the run stops asking once `TimeBudget` is
   spent, and the next runs ask for the companies it did not reach. Each answer is kept on the
   instance, where the widget and `gibasm-get-dashboard-scores` read it. Cortex lets the command run
   for `ExecutionTimeout` seconds.
3. When `CloseJobIncident` is `true`, closes the incident the job opened for this run: as
   `Resolved` when the command ran, its War Room entry listing each company with what became of
   it, or as `Other` when the command failed: for example when `Instance` names no enabled
   instance, when the command refuses an input, such as a `Limit` above 20, when Group-IB ASM
   does not answer the company lookup, or when `ExecutionTimeout` runs out. The error is in the
   War Room entry of step 2. A company Group-IB ASM fails for does not fail the command: the
   entry lists it as `failed`, and the incident is closed as `Resolved`.

Without `Instance`, every enabled instance refreshes the companies it reaches and keeps their
scores itself. Several instances of one ASM account therefore each ask Group-IB ASM for the same
companies; the widget reads a company's score from the instance that returned the company, so
set `Instance` only where that one instance serves the widget, for example when the widget's
`instance` argument names it. An error from any of the instances takes step 3 to the `Other`
close, although the others may have refreshed their companies; the War Room entry shows what
each instance returned.

## Running it from a job

In Cortex XSOAR, create a time-triggered job (**Jobs** > **New Job**): make it **Recurring**, every
hour, and select this playbook. Under **Queue Handling**, choose not to trigger a new job instance
while one is running. A playbook installed from the pack is locked for editing, apart from some
input values: to change the others, detach it, or duplicate it and select the copy in the job. A
detached playbook gets no updates from the pack.

The defaults fit an hourly job, and the inputs depend on its interval:

- Keep `TimeBudget` below the interval, 30 minutes against an hour by default, and
  `ExecutionTimeout` at least a minute above `TimeBudget`.
- Keep `MaxAge` at most the interval minus `TimeBudget`: 30 minutes with the defaults, which
  is why `MaxAge` defaults to `25`. A run can ask for a company late in its budget and the next run can reach
  it at its start; with a larger `MaxAge` that run holds the company, and the job leaves its
  score about two hours without a refresh.

Renders still ask Group-IB ASM sometimes. A render asks for a company whose last request is older
than the widget's `max_age`, 60 minutes by default, which with an hourly job happens when a run
reaches the company later in its budget than the run before it did, or when no run reaches it
because a run's budget ran out or the refresh failed. A render also asks again after a failed
request when it can wait at least twice as long as that request did and at least a minute longer.
Such a render waits for Group-IB ASM only within its own `time_budget`, and when ASM does not answer
in time it shows the score the instance kept, where the widget's `max_age` is above 0.

## Inputs

| Input | Description |
| --- | --- |
| `Instance` | Name of the Group-IB Attack Surface Management instance to refresh. Leave empty to run the refresh on every enabled instance; each refreshes the companies it reaches and keeps their scores itself, so several instances of one ASM account each ask Group-IB ASM for the same companies. |
| `CompanyIDs` | Comma-separated company IDs to refresh. Leave empty for the active companies the instance reaches, the first by name, as many as `Limit`. |
| `Limit` | How many active companies to refresh when `CompanyIDs` is empty, 1 to 20. Defaults to `10`, the companies the widget shows. |
| `MaxAge` | Minutes within which a company's last request, answered, running or failed, holds it back; after a failure, a request that can wait at least twice as long as the failed request and at least a minute longer goes out. Defaults to `25`. `0` asks for every company. Keep it at most the job's interval minus `TimeBudget`, 30 minutes for an hourly job with the default `TimeBudget`; a larger value can hold a company through a whole run. |
| `Timeout` | Seconds each request waits for Group-IB ASM, 1 to 1800, and never longer than what `TimeBudget` leaves. Defaults to `900`. Leave empty for the instance's **Dashboard and report timeout (seconds)**. |
| `TimeBudget` | Seconds the refresh may run, 60 to 86400. Defaults to `1800`; keep it below the job's interval, `MaxAge` at most the interval minus `TimeBudget`, and `ExecutionTimeout` at least a minute above it. |
| `ExecutionTimeout` | Seconds Cortex lets the refresh command run, passed as its `execution-timeout`. Defaults to `1860`; keep it at least a minute above `TimeBudget`. |
| `CloseJobIncident` | Set to `false` to leave the job's incident open after the refresh, whether it ran or failed. Defaults to `true`. A job set not to trigger a new instance while one runs then waits until someone closes that incident. |

## Outputs

None. `gibasm-refresh-dashboard-scores` writes `GIBASM.DashboardScoreRefresh` to the job
incident's context.

## Dependencies

The `gibasm-refresh-dashboard-scores` command of an enabled Group-IB Attack Surface Management
instance.

## Notes for the SOC lead

- The `Instance` input sets `using` on the command, for a deployment with several ASM instances:
  each instance keeps the scores of its own companies, so the job names the instance to refresh,
  or leaves `Instance` empty to refresh every enabled instance.
- On a loaded platform Group-IB ASM can take a quarter of an hour to compute a score, so the
  defaults let each request wait up to 15 minutes (`Timeout`) and a run take up to 30
  (`TimeBudget`). When ASM answers that slowly, a run refreshes only a few companies and the
  next runs reach the others; a request that runs out of time fails, and the widget keeps
  showing the last score it has. Where ASM answers within minutes, lower `Timeout`,
  `TimeBudget` and `ExecutionTimeout` together, keeping `ExecutionTimeout` at least a minute
  above `TimeBudget`.
- Run from the War Room without these arguments, `gibasm-refresh-dashboard-scores` keeps to a
  four-minute `time_budget` and waits for the instance's **Dashboard and report timeout
  (seconds)**; the job's longer defaults come from this playbook's inputs.
- The refresh asks Group-IB ASM for one company at a time, paced by the instance's **Delay
  between API requests (seconds)**.
- A failed refresh command takes its error path to the `Other` close; the other tasks continue
  on error. Look for job incidents closed as `Other` to find failed runs.

## Playbook Image

---

![Group-IB ASM - Refresh Security Scores](../doc_files/Group-IB_ASM_-_Refresh_Security_Scores.png)
