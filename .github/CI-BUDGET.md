# NetShield private development CI policy

The private development repository exhausted its included GitHub Actions compute allowance in December 2026. To prevent repeated expensive scheduled runs, the complete CI suite is available via Actions > CI > Run workflow (select `netshield-v1.0-release`). Full CI remains automatic on main and pull requests. Direct pushes to the private release branch require a deliberate full validation run before publishing a release.

Nightly fuzz, Nightly load test, Cluster smoke, Helm chart, and Greenbone OpenVAS no longer have cron triggers. Their existing job steps and manual triggers are retained, as are relevant pull-request triggers. Greenbone was already manually disabled by the repository owner; enable only when resources are available. Other existing triggers and security checks are unchanged.

While the hosted allowance is exhausted, test in an isolated local checkout instead of rerunning failed hosted jobs. A skipped or blocked Actions run is not a passing test. Do not increase spending limits or expose the private repository to obtain more compute. Review the allowance before starting a full suite.
