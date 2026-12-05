BINARY=asha-linux
VERSION=0.9.0
DESKTOP_FILE=asha-scanner.desktop
ICON_FILE=assets/icon.png
# The one account allowed to run the root network helper without a password.
# Defaults to the user who invoked make (or sudo make); never root.
INSTALL_USER ?= $(or $(SUDO_USER),$(shell id -un))

.PHONY: all build test clean install run gui web

all: build

build:
	@echo "Building $(BINARY) v$(VERSION)..."
	go build -tags gtk_native -ldflags="-s -w" -o $(BINARY) .
	@echo "Build successful: ./$(BINARY)"

test:
	@echo "Running tests..."
	go test -v ./...

gui: build
	./$(BINARY) gui

run: build
	./$(BINARY)

web: build
	./$(BINARY) serve -port 8080

install: build
	@echo "Installing $(BINARY) to /usr/local/bin/..."
	sudo cp $(BINARY) /usr/local/bin/
	sudo chmod +x /usr/local/bin/$(BINARY)
	@echo "Installing helper binaries to /usr/local/bin/..."
	sudo cp bin/xray /usr/local/bin/ 2>/dev/null || true
	sudo cp bin/aether /usr/local/bin/ 2>/dev/null || true
	sudo cp bin/tun2socks /usr/local/bin/ 2>/dev/null || true
	sudo install -m 0755 -o root -g root bin/asha-net-helper /usr/local/bin/asha-net-helper
	sudo chmod +x /usr/local/bin/xray /usr/local/bin/aether /usr/local/bin/tun2socks 2>/dev/null || true
	sudo setcap cap_net_admin,cap_net_bind_service=+ep /usr/local/bin/tun2socks 2>/dev/null || true
	@echo "Configuring passwordless TUN routing for $(INSTALL_USER) only..."
	@if [ -z "$(INSTALL_USER)" ] || [ "$(INSTALL_USER)" = "root" ]; then \
		echo "Refusing to grant the network helper to '$(INSTALL_USER)'. Run as your normal user, or pass INSTALL_USER=<name>."; \
		exit 1; \
	fi
	@if ! id -u "$(INSTALL_USER)" >/dev/null 2>&1; then echo "No such user: $(INSTALL_USER)"; exit 1; fi
	echo "$(INSTALL_USER) ALL=(root) NOPASSWD: /usr/local/bin/asha-net-helper" > .asha-sudoers.tmp
	sudo visudo -cf .asha-sudoers.tmp
	sudo install -m 0440 -o root -g root .asha-sudoers.tmp /etc/sudoers.d/asha-scanner
	rm -f .asha-sudoers.tmp
	@echo "Installing icon and desktop entry..."
	sudo mkdir -p /usr/share/icons/hicolor/256x256/apps/
	sudo cp $(ICON_FILE) /usr/share/icons/hicolor/256x256/apps/asha-scanner.png
	sudo cp $(DESKTOP_FILE) /usr/share/applications/
	sudo update-desktop-database 2>/dev/null || true
	@echo "Installed successfully! Asha Scanner is now in your Linux Application Menu."

clean:
	rm -f $(BINARY)
