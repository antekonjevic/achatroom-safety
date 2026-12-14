# Security policy

## Reporting a vulnerability

Report security problems in the report service, the moderation tools or the ban-list
format the same way as the rest of the project: through GitHub's private vulnerability
reporting on
[achatroom-server](https://github.com/antekonjevic/achatroom-server/security). Open the
**Security** tab, then choose **Report a vulnerability**. Only you and the maintainer can
see the report.

Please do not open public issues for security problems.

The project's [security policy](https://github.com/antekonjevic/achatroom-server/blob/main/SECURITY.md)
gives the response times, the safe harbour and what is out of scope. The project's own
assessment is at
[achatroom.interesting-projects.com/security.html](https://achatroom.interesting-projects.com/security.html).
Nobody outside the project has reviewed or audited this code.

## In scope here

- The report service (`cmd/report`, `internal/reports`) and the instance the project
  operates.
- The inbox and ban-list tools (`cmd/inbox`, `cmd/banlist`) and their key files.
- The ban-list format and its signature (`internal/banlist`), which the app checks.
