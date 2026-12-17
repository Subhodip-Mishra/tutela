package main

import (
	"fmt"
	"os"

	"github.com/subhodip/tutela/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "tutela:", err)
		os.Exit(1)
	}
}
