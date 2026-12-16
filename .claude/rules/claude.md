# Rules for Claude

The development rules are in `CONTRIBUTING.md` and apply to Claude as to any contributor. The rules below concern only how Claude works.

- Do not commit and do not push without a direct request.
- Work is done only after the checks from `CONTRIBUTING.md` pass, and Claude shows their results.
- When the plan-first rule applies, the plan is agreed with the user before implementation. A detailed task brief does not replace the plan. For such a brief the plan is short: it does not repeat the brief. It lists only what the brief leaves open: each open decision with a proposed answer, new errors, new dependencies, and every point where the work will differ from the brief.
- When a test fails, write why it failed before proposing any change to the test.
- A new dependency is discussed with the user before it is added.
- When the user states a development rule, record it in `CONTRIBUTING.md`. A rule that concerns only Claude goes into this file.
- The report of a task says how many full runs of the checks were made. `CONTRIBUTING.md` says when to run the checks.
