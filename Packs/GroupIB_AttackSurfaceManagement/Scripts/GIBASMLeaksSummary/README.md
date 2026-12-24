Renders the **Summary** section of the **Leaks & Darkweb** tab of the `GIB ASM Issue` layout:
a Markdown digest of the tab's leaked-credential and darkweb fields, or one line saying that
the tab does not apply to the issue.

The tab's other sections, Leaked Credentials, Leaked Records and Darkweb Mentions, are filled for
the issues of two ASM categories only, `Leaked Credentials` and `Darkweb mentions`. For an issue of
any other category the tab would show three empty sections without saying why; this section says
why.

## Behavior

The script reads the incident (`demisto.incident()`), its type and its custom fields, and
returns one Markdown entry.

1. An incident that is not a `GIB ASM Issue` gets one line naming the script's purpose and the
   incident's type.
2. An issue of the **Leaked Credentials** category (`GIB ASM Category`): the leak type
   (`GIB ASM Leak Type`) and the number of records (`GIB ASM Leak Count`, or the number of rows of
   `GIB ASM Leak Records` when the count is empty), then the accounts (`GIB ASM Leak Accounts`) and
   the domains (`GIB ASM Leak Domains`), each falling back to the grid's `login` and `domain`
   columns, the leaks the records come from (`leak_name`), the span of their dates (`date`), and
   whether the records carry a `password`: `present in 10 of 12 records (not shown here)` or
   `absent from the 12 records`. A password is never printed, whatever the grid holds. Under the
   instance's **Leaked credential rows** setting `redacted` the rows carry no `login` and no
   `password` column, and the accounts and the passwords read
   `withheld by the instance's Leaked credential rows setting`. When **GIB ASM Leak Count** is above
   zero and the grid holds no row, the setting is `omit` or the rows did not reach the incident,
   which the incident does not tell apart: the count reads
   `12 records, none in this incident (withheld by the Leaked credential rows setting, or not received)`,
   and the passwords read `not in this incident`, and so do the accounts unless **GIB ASM Leak
   Accounts** holds values and the domains unless **GIB ASM Leak Domains** does. An empty grid with
   a count of zero, or without a count, names no account: `Accounts (0): none`. When the grid holds
   fewer rows than the count, it holds the first rows the instance's **Maximum credential rows per
   record** setting copies, or the rows that reached the incident, which the incident does not tell
   apart either: the count reads
   `12 records, 10 of them in this incident (the rest not copied by the Maximum credential rows per record setting, or not received)`,
   and the leaks and the dates, which come from the grid, end with
   `(of the 10 records in this incident)`, while the accounts and the domains come from their
   fields, which cover every row.
3. An issue of the **Darkweb mentions** category: the number of posts
   (`GIB ASM Darkweb Mentions`), the newest one and, when it differs, the oldest, then the
   forums, the nicknames and the topics. The text of a post is never printed: it is untrusted
   and may quote third-party leaked data; the Darkweb Mentions grid shows its excerpt.
4. An issue of any other category:
   `**CATEGORY** issues carry no leaked credentials or darkweb mentions; this tab is filled for Leaked Credentials and Darkweb mentions issues only.`,
   for example with `**SSL/TLS Security**`. An issue without a category:
   `This issue carries no ASM category; the Leaks & Darkweb tab is filled for Leaked Credentials and Darkweb mentions issues only.`

Every value is shown as written, on one line, with Markdown's link, image, emphasis and HTML syntax
escaped. A list is cut at ten values, then `+N more`. A grid handed as JSON text is parsed, a grid
row without a value counts as no row, and a multi-select handed as one text is split on commas; a
field that is missing or of another shape reads as empty, so the section renders for every incident.
The category is matched whatever its letter case.

## Inputs

None. The script reads the incident it runs on.

## Outputs

None. The script returns a Markdown entry for the layout section, not context.

## Errors

A failure renders an error entry in the section, `GIBASMLeaksSummary failed: REASON`.
