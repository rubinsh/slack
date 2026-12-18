# Local mautrix-go source

`mautrix-go/` is selected by the root `go.mod` replacement. Its upstream source is
`maunium.net/go/mautrix v0.32.1-0.20261026145030-920bc073ba8d`, commit
`920bc073ba8d049efdaf7e9a3959244600dc7d99`.

Verified upstream module checksum:
`h1:DsMn0i7cBKcQZ0AVxJm9hfWAu6xJdjRrf457EtXxyNY=`.

Local changes are confined to the existing provisioning checks in
`bridgev2/matrix/provisioninglogin.go` and `provisioning_clienthttp.go`, plus
`provisioninglogin_owner_test.go` and `provisioninglogin_owner_routes_test.go`.
Do not replace this directory with an unpatched stock module during an SDK
refresh. Compare against the pinned source and carry forward the regression
coverage, including successful owner operations.

The SDK is a nested module, so the bridge's `go test ./...` does not run these
tests. Run them explicitly:

```sh
(cd third_party/mautrix-go && go test -tags goolm ./bridgev2/matrix)
```

# Local slackgo source

`slackgo/` is selected by the root `go.mod` replacement of
`github.com/slack-go/slack`. Its upstream source is
`github.com/beeper/slackgo v0.0.0-20261029160706-43f4ff488d4b`, commit
`43f4ff488d4b4c4f42acde3c39db6a63ff14141f`, without `examples/`, `.github/`,
`logo.png`, `Makefile`, `mise.toml` and `CONTRIBUTING.md`.

The one local change is in `block_rich_text.go`: a table block's cells decode
as `RichTextBlock`, and Slack also sends plain `raw_text` and `raw_number`
cells there. Their text (or a number's value) is kept as a one-section rich
text, where upstream drops it. `TestTableBlockPlainCells` in
`block_table_test.go` covers it. Carry the patch forward when refreshing the
library. Run its tests explicitly:

```sh
(cd third_party/slackgo && go test .)
```
