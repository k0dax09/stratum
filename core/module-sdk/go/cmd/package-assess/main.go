package main

import (
	"os"

	stratum "stratum.local/module-sdk"
)

func main() {
	request, err := stratum.ReadRequest(os.Stdin)
	if err != nil || request.Verdict().Write(os.Stdout) != nil {
		os.Exit(1)
	}
}
