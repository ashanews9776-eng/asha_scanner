//go:build !gtk_native

package web

import "fmt"

// gtkLaunchNative is the fallback used when the build has no gtk_native tag:
// native WebKitGTK windows require the webkit2gtk-4.1 dev package on the
// build machine, so builds without it fall back to the browser app-mode
// chain inside LaunchDesktopWindow.
func gtkLaunchNative(title, uri string, width, height int) error {
	return fmt.Errorf("native window not built (use: make build) — falling back to browser")
}
