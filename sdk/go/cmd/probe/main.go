package main

import (
	"os"

	stratum "stratum.local/module-sdk"
)

func main() {
	ping, err := stratum.ReadPing(os.Stdin, "probe")
	if err != nil || ping.Pong().Write(os.Stdout) != nil {
		os.Exit(1)
	}
}
