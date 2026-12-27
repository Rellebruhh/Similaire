// Command similaire-harvest builds the Similaire catalog: collect reads the sources and writes the work folder for the
// gate, check checks a catalog file, snapshot builds a snapshot from the gate's output and verify verifies one.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/contract"
)

const usage = "usage: similaire-harvest collect|check|snapshot|verify [flags]"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "similaire-harvest:", err)
		os.Exit(1)
	}
}

// run starts one command. Each command has a function of its own in a file of its own, so that a new one only adds a case.
func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "collect":
		return collectCmd(args[1:], out)
	case "check":
		return check(args[1:], out)
	case "snapshot":
		return snapshotCmd(args[1:], out)
	case "verify":
		return verifyCmd(args[1:], out)
	}
	return errors.New(usage)
}

func check(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	schema := fs.String("schema", "schema/app.schema.json", "entry schema")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("check needs exactly one catalog file")
	}
	c, err := contract.New(*schema)
	if err != nil {
		return err
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := c.Catalog(f)
	if err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	fmt.Fprintf(out, "%s: %d entries match the contract\n", fs.Arg(0), n)
	return nil
}
