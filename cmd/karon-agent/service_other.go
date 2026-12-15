//go:build !windows

package main

import "context"

func maybeRunAsWindowsService(_ func(ctx context.Context)) bool {
	return false
}
