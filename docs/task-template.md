# Task template

A task for an agent says what, why, where and done-when. The rules are not in the task: they are in [CONTRIBUTING.md](../CONTRIBUTING.md) and in `.claude/rules/claude.md`.

## The form

```
Task <id>: <one line>. Branch: <name>, from the latest origin/main.

Why: <what the person gets, in one or two sentences>

Read first: <files, and ADRs if any>

Step 1: <what to report before any change, then stop>
  or: No stop.

What to do:
- <...>

Done when:
- <...>

Not in this task:
- <...>
```

A task has these parts and no other. "Step 1" with a stop is necessary when the "Workflow" section of `CONTRIBUTING.md` asks for a plan. In each other case the task says "No stop".

## The report

The first line says the result and the number of the pull request. Then, in this order:

1. What was done.
2. Each difference from the plan, and why.
3. The tests.
4. What was not checked by a run.
5. The checks, with the number of full runs of the workspace.

## An example: task 8.1.7

```
Task 8.1.7: no slice indexing on bytes in net-core. Branch: fix/8.1.7-no-indexing,
from the latest origin/main.

Why: an index past the end of a slice is a panic. Where the bytes come from a peer, a
relay or a file, another machine can cause that panic.

Read first: the "Coding standard" section of CONTRIBUTING.md.

Step 1: run clippy with `indexing_slicing` on net-core outside tests. Report one table of
each place: the file and the line, where the bytes come from, and if a check before the
index makes it safe. Then stop.

What to do:
- Make each read of bytes from outside a checked read, with the error that its decoder
  already returns for a short input.
- Keep an index that cannot be out of range only with an `#[expect]` whose reason names
  the bound.
- Turn the lint on as deny in net-core.
- For each decoder that changes: a test that gives it each proper prefix of a valid input
  and gets an error.

Done when:
- Clippy is clean with the lint on, and no golden value changed.

Not in this task:
- The same lint in net-cli and in the bridge of the app. List their places in the report.
```
