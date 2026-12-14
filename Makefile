PREFIX ?= /usr/local
SBINDIR ?= $(PREFIX)/sbin
SYSTEMD_DIR ?= /etc/systemd/system

BIN_NAME = toshiba-charge-limit
SERVICE_NAME = toshiba-charge-limit.service

.PHONY: test install uninstall enable status

test:
	python3 -m unittest discover -s tests -v

install:
	install -D -m 755 src/toshiba_charge_limit.py $(DESTDIR)$(SBINDIR)/$(BIN_NAME)
	install -D -m 644 systemd/$(SERVICE_NAME) $(DESTDIR)$(SYSTEMD_DIR)/$(SERVICE_NAME)
	@echo "Installed $(SBINDIR)/$(BIN_NAME) and $(SYSTEMD_DIR)/$(SERVICE_NAME)"
	@echo "Run 'sudo systemctl daemon-reload && sudo systemctl enable --now $(SERVICE_NAME)' to enable."

enable: install
	systemctl daemon-reload
	systemctl enable --now $(SERVICE_NAME)

uninstall:
	-systemctl disable --now $(SERVICE_NAME) 2>/dev/null || true
	rm -f $(DESTDIR)$(SYSTEMD_DIR)/$(SERVICE_NAME)
	rm -f $(DESTDIR)$(SBINDIR)/$(BIN_NAME)
	-systemctl daemon-reload 2>/dev/null || true

status:
	$(SBINDIR)/$(BIN_NAME) status
