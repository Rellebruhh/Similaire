// Command similaire-harvest builds the Similaire catalog. For now it can only check a catalog file.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/contract"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "similaire-harvest:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "check" {
		return errors.New("usage: similaire-harvest check [-schema FILE] CATALOG")
	}
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	schema := fs.String("schema", "schema/app.schema.json", "entry schema")
	if err := fs.Parse(args[1:]); err != nil {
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
