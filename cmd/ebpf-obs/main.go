package main

import (
	"fmt"
	"os"

	"github.com/ebpf-observability/framework/cmd/ebpf-obs/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}