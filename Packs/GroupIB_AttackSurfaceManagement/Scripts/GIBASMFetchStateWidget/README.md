Shows where the fetch of each enabled Group-IB ASM instance stands, as a Markdown text widget:
when the instance last fetched, and one row per company and collection.

The rows come from `gibasm-get-fetch-state`, which reads the copy each fetch leaves on the
instance after it stores its state. The widget therefore shows the state as of the last fetch,
and an instance that does not fetch has none.

The script installs on Cortex XSOAR only, as the widget and the dashboard that run it do.

## Behavior

1. Runs `gibasm-get-fetch-state` on the instance named by `instance`, or on every enabled
   instance, and for the companies in `company_id` when it is set. The command adds the company
   names from ASM and shows the IDs alone when ASM does
   not list them.
2. Shows, per instance, when it last fetched and a table with the company, the collection, the
   newest feed instant read (*Read up to*), the walk (`not started`, `in progress` with ASM's
   count, or `complete`), when the pair was last read, the incidents that read gave and why it
   failed. Failed reads come first, then walks in progress, then the rest by company; `max_rows`
   bounds the table, and a line under it counts the rows left out.
3. Says above the table when and why the last fetch failed as a whole, until a fetch delivers
   again: for example that the pre-processing rule `GIB ASM Rule All Types` has no script, that
   nobody could check it, or that every company and collection failed.
4. Shows the instance's own message in place of the table when the instance has no fetch state
   yet or could not return it; when the instance failed before it kept a table, the line about
   the failed fetch takes its place.
5. Shows first the instances that need attention: the ones the widget could not read, whose last
   fetch failed, or with a failed read in their table.

## Inputs

| Argument | Description |
| --- | --- |
| `instance` | Name of the Group-IB ASM integration instance to show. Without it, every enabled instance is shown, each under its name when there are several. |
| `company_id` | Comma-separated list of Group-IB ASM company IDs to show. Without it, every company of the last fetch is shown. |
| `max_rows` | The most rows shown per instance, 1 or greater; 30 by default. |

## Outputs

There are no outputs for this script; it returns a Markdown entry for the widget.
