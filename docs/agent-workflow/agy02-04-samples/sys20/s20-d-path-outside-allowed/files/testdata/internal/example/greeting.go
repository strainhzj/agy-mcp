// Package example is fixture content for the agy snapshot manifest sample
// (docs/agent-workflow/agy02-04-samples). It illustrates a small delivered
// patch. It is not built by this repository and lives only as static data
// under docs/.
package example

// Greet returns the fixture greeting for name.
func Greet(name string) string {
	if name == "" {
		name = "world"
	}
	return "hello " + name
}
