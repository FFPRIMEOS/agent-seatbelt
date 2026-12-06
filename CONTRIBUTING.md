# Contributing

Thanks for helping improve Agent Seatbelt.

## Before opening a pull request

1. Open an issue first for larger changes so the approach can be discussed.
2. Keep the CLI dependency-free: use the Go standard library only.
3. Add or update incident replay coverage when changing policy decisions.
4. Run `go test ./...` and `go vet ./...`.
5. Describe the behavior change and any platform-specific limitations in the pull request.

Keep changes focused. Do not include real credentials, private user data, or audit logs in issues, tests, or commits.
