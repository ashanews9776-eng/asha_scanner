//go:build gtk_native

package web

/*
#cgo pkg-config: gtk+-3.0 webkit2gtk-4.1
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>

// asha_show creates the main window, embeds a WebKit web view pointing at
// uri, and runs the GTK main loop until the window is closed. Returns 1 when
// no display is available (gtk_init_check failed), 0 on normal close.
static int asha_show(const char *title, const char *uri, int width, int height) {
    if (!gtk_init_check(NULL, NULL)) return 1;

    GtkWidget *win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(win), title);
    gtk_window_set_default_size(GTK_WINDOW(win), width, height);

    GtkWidget *view = webkit_web_view_new();
    webkit_web_view_load_uri(WEBKIT_WEB_VIEW(view), uri);
    gtk_container_add(GTK_CONTAINER(win), view);

    g_signal_connect(win, "destroy", G_CALLBACK(gtk_main_quit), NULL);

    gtk_widget_show_all(win);
    gtk_main();
    return 0;
}
*/
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

// gtkLaunchNative opens a native WebKitGTK window (no browser involved) and
// blocks until the user closes it. Must be built with -tags gtk_native.
func gtkLaunchNative(title, uri string, width, height int) error {
	// GTK requires every call on one OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	titleC := C.CString(title)
	defer C.free(unsafe.Pointer(titleC))
	uriC := C.CString(uri)
	defer C.free(unsafe.Pointer(uriC))

	rc := C.asha_show(titleC, uriC, C.int(width), C.int(height))
	if rc == 1 {
		return fmt.Errorf("no display available (gtk_init_check failed)")
	}
	return nil
}
