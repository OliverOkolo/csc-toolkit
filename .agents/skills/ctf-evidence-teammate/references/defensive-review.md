# Defensive review and validation

Use this route for supplied code, configuration and defensive checks. Start with the expected behaviour and the relevant file or changed lines. For a large repository, search for the named control, inspect its callers, and check only the code that can affect the stated behaviour. [OWASP Code Review Guide](https://owasp.org/projects/code-review-guide)

1. Identify the enforceable control and the boundary it protects. Cite the exact code or config location and the ordinary behaviour affected. Mark a suspicious pattern as a candidate until the control path is understood.
2. Recommend the smallest fix that preserves existing intended behaviour. For an authorised patch, use a local working copy and record the baseline first. Review the diff, run the narrow existing test or a direct policy check with synthetic allowed and denied cases, and check ordinary service health. A denial response alone can also mean the service is broken.
3. For a restore drill, record the source checksum, restore into a scratch location, compare the restored bytes and check ordinary behaviour if there is a local test. Report which checks actually passed.

For handoff, give the affected path and line, impact, fix and the test result or missing test. Keep traces and secret values out of the team summary.
