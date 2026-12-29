// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Package main converts CBOM input -> HTML or PDF -> stdout or a regular report file.
package main

import (
	"bytes"
	_ "embed"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed template.html
var templateHTML string

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Parse the operation before opening output. "-" means PDF on stdout, while
// "-html" requests HTML on stdout and must never be treated as a filename.
func run(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("breachsafe-pdf", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	theme := flags.String("theme", "white", "report palette (white or black)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *theme != "white" && *theme != "black" {
		return fmt.Errorf("--theme must be white or black")
	}
	args = flags.Args()
	if len(args) < 1 || len(args) > 2 {
		return fmt.Errorf("usage: breachsafe-pdf [--theme white|black] <cbom.json|-> [output.html|output.pdf|-|-html]")
	}
	destination := ""
	if len(args) == 2 {
		destination = args[1]
	}
	pdf := destination == "-" || strings.HasSuffix(strings.ToLower(destination), ".pdf")
	data, err := readReport(args[0], stdin)
	if err != nil {
		return err
	}
	output, err := convert(data, pdf, *theme)
	if err != nil {
		return err
	}
	switch destination {
	case "", "-", "-html":
		_, err = io.Copy(stdout, bytes.NewReader(output))
		return err
	default:
		return saveReport(destination, output)
	}
}

func readReport(source string, stdin io.Reader) ([]byte, error) {
	if source != "-" {
		file, err := os.Open(source)
		if err != nil {
			return nil, fmt.Errorf("open CBOM: %w", err)
		}
		defer file.Close()
		stdin = file
	}
	return readBounded(stdin, "CBOM")
}

func readBounded(source io.Reader, kind string) ([]byte, error) {
	const limit = 128 << 20
	data, err := io.ReadAll(io.LimitReader(source, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", kind, err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s exceeds 128 MiB", kind)
	}
	return data, nil
}

func convert(data []byte, pdf bool, theme string) ([]byte, error) {
	rd, err := ParseCBOM(data)
	if err != nil {
		return nil, err
	}
	var html bytes.Buffer
	if err := RenderHTML(rd, templateHTML, theme, &html); err != nil {
		return nil, fmt.Errorf("render HTML: %w", err)
	}
	if pdf {
		return RenderPDF(html.Bytes())
	}
	return html.Bytes(), nil
}

// Keep the old report if rendering, writing or closing the new one fails.
func saveReport(destination string, data []byte) error {
	// An atomic rename over a device such as /dev/full could replace it
	// instead of reporting that the destination cannot accept the report.
	info, err := os.Lstat(destination)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("write report: destination must be a regular file")
	}
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect report destination: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(destination), ".report-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), destination)
}
