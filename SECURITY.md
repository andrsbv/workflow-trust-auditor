# Security policy

This early release is a static review aid, not a production security guarantee. Supported version: 0.1.x.

Report vulnerabilities privately to andres.bohorquez.villao23@gmail.com. Include a minimal synthetic reproducer, affected version, expected behavior and impact. Do not send live credentials or customer data. There is no promised response-time SLA or bug bounty.

The scanner reads a stable local checkout. It does not execute workflow content, fetch actions, access the GitHub API or retrieve secrets. YAML is composed without object constructors and bounded before conversion. Inputs and HTML output are still attack surfaces: run in an isolated environment for hostile repositories.

Reports retain repository-relative paths, job IDs, field names and permission metadata. Review them before sharing. Baselines can accept existing findings; protect their review process. See docs/analysis.md for explicit coverage and filesystem limitations.
