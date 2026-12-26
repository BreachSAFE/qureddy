// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Escaped HTML -> WeasyPrint stdin -> complete PDF bytes or an error.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// RenderPDF runs the image's print engine with the same self-contained page
// used by -html. No input or renderer diagnostics belong on the command line.
func RenderPDF(html []byte) ([]byte, error) {
	// Finish before the outer CLI's 45-second deadline so it can clean up.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "weasyprint", "--quiet", "-", "-")
	cmd.Stdin = bytes.NewReader(html)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open PDF output: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start WeasyPrint: %w", err)
	}
	pdf, err := readBounded(out, "PDF")
	// Closing the pipe on a size error lets the writer exit before Wait.
	out.Close()
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("render PDF: %w", ctx.Err())
	}
	if err != nil {
		return nil, err
	}
	if waitErr != nil {
		return nil, fmt.Errorf("render PDF: %w", waitErr)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) || !bytes.HasSuffix(bytes.TrimSpace(pdf), []byte("%%EOF")) {
		return nil, errors.New("incomplete PDF")
	}
	return pdf, nil
}
