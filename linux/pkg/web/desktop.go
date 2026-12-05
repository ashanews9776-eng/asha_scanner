package web

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"
)

// FindFreePort returns an available local TCP port.
func FindFreePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 8080
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// LaunchDesktopWindow starts the web server and opens a dedicated native window.
// Preference order: 1) native WebKitGTK window (built with -tags gtk_native —
// no browser at all), 2) browser app-mode (Chromium/Brave/Firefox/Epiphany),
// 3) system default browser via xdg-open.
func LaunchDesktopWindow(port int) error {
	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	srv := NewServer(port)

	// Start web server in background
	go func() {
		if err := srv.Start(); err != nil {
			fmt.Printf("[SERVER ERROR] %v\n", err)
		}
	}()

	// Wait 200ms for server socket to bind
	time.Sleep(200 * time.Millisecond)

	// Preferred: native WebKitGTK window (built with -tags gtk_native —
	// no browser at all). Falls back to the browser chain when the window
	// can't open (headless machine, missing webkit at runtime).
	if err := gtkLaunchNative("Asha Scanner — Linux Desktop", url, 1100, 780); err == nil {
		return nil
	}

	// Candidate window browsers in priority order
	browserBin := ""
	var args []string

	if path, err := exec.LookPath("chromium"); err == nil {
		browserBin = path
		args = []string{
			fmt.Sprintf("--app=%s", url),
			"--window-size=1080,780",
			"--class=asha-scanner",
			"--user-data-dir=" + os.TempDir() + "/asha-scanner-profile",
		}
	} else if path, err := exec.LookPath("brave"); err == nil {
		browserBin = path
		args = []string{
			fmt.Sprintf("--app=%s", url),
			"--window-size=1080,780",
			"--class=asha-scanner",
			"--user-data-dir=" + os.TempDir() + "/asha-scanner-profile",
		}
	} else if path, err := exec.LookPath("epiphany"); err == nil {
		browserBin = path
		args = []string{fmt.Sprintf("--application-mode=%s", url)}
	} else if path, err := exec.LookPath("firefox"); err == nil {
		browserBin = path
		args = []string{"--new-window", url}
	} else if path, err := exec.LookPath("xdg-open"); err == nil {
		browserBin = path
		args = []string{url}
	}

	if browserBin == "" {
		return fmt.Errorf("no suitable browser found. Please open %s manually", url)
	}

	// Chromium and Brave require --no-sandbox when running with root/sudo privileges
	if os.Geteuid() == 0 {
		args = append(args, "--no-sandbox")
	}

	fmt.Printf(" [DESKTOP] Launching native window via %s...\n", browserBin)
	// #nosec G204 — browser resolved via LookPath from a fixed candidate list
	// Args[0] is the program name; without it the first flag (--app=…) was lost.
	cmd := &exec.Cmd{Path: browserBin, Args: append([]string{browserBin}, args...)}
	return cmd.Run()
}
