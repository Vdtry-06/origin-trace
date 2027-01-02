# Stability and the road to 1.0

origin-trace is before 1.0. This page says what you can build on today, what may still change, and what has to happen before 1.0.

## What is committed now

- **Graphs stay readable.** A graph written by any release is read by every later release. `version` names the format: `origin-trace/v1` since v0.22.0, and `origin-trace/v0` before, which is still read ([graph format](graph-format.md)). Import writes only to v1 graphs; `origin-trace migrate` converts a v0 graph.
- **Exit codes keep their meaning:** 0 to 4, as in [commands](commands.md#exit-codes). A fix can change which code a given graph gets; the release notes say so.
- **JSON schema names.** JSON reports name their layout in a `schema` field, such as `origin-trace/audit-report/v1`. A release may add fields under the same name; a change that is not compatible gets a new name. Validate a report with the schema file of the release that wrote it: an older file can refuse an added field. The layouts described by a JSON Schema are in [`docs/schemas`](schemas).

The commitment to read graphs goes one way: an older release may refuse a graph that a newer one wrote, also when both say `origin-trace/v1`. It refuses a field it does not know, or an unknown value where the format lists the values (an evidence `type`, for example), rather than analyse the graph without it. It reads a new value of an open list. For example, v0.27.2 refuses a graph with an edge from an artifact to itself, which v0.27.4 writes. Use one release everywhere, or upgrade the readers first.

## What may still change

- Commands and flags: names, defaults, and what they accept.
- The wording and layout of reports in Markdown and HTML.
- Text output, warnings and error messages. Scripts should read the JSON output and the exit code.
- Lists that are open by design: issue codes, coverage metrics, verification statuses, and in the graph `basis` and `source` of `names`. Accept values you do not know.
- Results, when a rule was wrong. A status can change between releases on the same graph.

## How a break is handled

1. A change that would give the graphs already written another layout or meaning gets a new `version`, and a command that converts the old ones, as v0.22.0 did with `migrate`. A field or value that is only added keeps the `version`, and older releases refuse a graph that has it, unless it is a value of an open list.
2. A JSON layout that is not compatible gets a new `schema` name.
3. Every change in behavior is in the [release notes](https://github.com/Vdtry-06/origin-trace/releases), under **Behavior changes**.
4. A bug that lets untrusted input mislead `verify`, `coverage`, `audit` or `impact` is handled as a security problem ([security policy](../SECURITY.md)); its advisory names the affected releases. Other wrong results are fixed and listed in the release notes.

## Conditions for 1.0

All three are needed. None is met today.

- **At least one real pilot:** a team outside the project runs origin-trace on its own pipeline ([pilot guide](pilot.md)).
- **No graph format change across three releases in a row.** A new field or value counts as a change, not only a new `version`. The last one was in v0.27.3.
- **[Getting started](getting-started.md) done from start to end by someone outside the project,** and the page corrected where they got stuck.

There is no date for 1.0.
