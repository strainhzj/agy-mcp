// Command agreet is fixture content for the S20-d path outside allowed_paths
// sample. The manifest lists this file, but allowed_paths does not cover the
// cmd/ tree, so an adapter must refuse the package before applying it.
package main

import (
	"fmt"

	"internal/example"
)

func main() {
	fmt.Println(example.Greet("agy"))
}
