# Contributing

Contributions are welcome as ordinary pull requests. There is no contributor agreement to
sign: what you contribute is licensed like the rest of the repository, AGPL-3.0.

The maintainer decides what is merged. A small fix can go straight to a pull request. For
anything larger, and for any change to the report format or the ban-list format, open an
issue first so that the approach is agreed before you write it. The app depends on both
formats, so a change to either has to ship with an app update.

Before you open a pull request:

```
go vet ./... && go test -race ./...
test -z "$(gofmt -l .)"
```

A change to the ban-list format also rewrites `testdata/banlist-vector.json`
(`go test ./internal/banlist -update`).

The report service must never keep or log anything that identifies a sender, and it must
never be able to read a report it stores. A change that adds a log line, a file or a new
piece of state needs to say why it is safe; `docs/deploy.md` lists what the service keeps
and what it logs.

Security problems do not belong in issues or pull requests. See `SECURITY.md`.
