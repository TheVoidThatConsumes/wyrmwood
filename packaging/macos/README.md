# Wyrm on macOS (base mode)

Wyrm base mode uses the native macOS Wi-Fi scan and does not require a kernel
extension. It is the reliable mode on Apple Silicon.

## Install

```bash
python3 -m pip install --user wyrm
wyrm init
wyrm capabilities
wyrm scan --once
```

If macOS hides SSIDs, grant Location permission to the terminal or the
launchd job. `wyrm capabilities` will report scan availability.

## Full monitor mode

Full raw-frame detection requires a supported USB adapter with a macOS BPF
monitor driver. Built-in Apple Silicon Wi-Fi is inventory/scan-only. See the
release adapter matrix; `wyrm capabilities` reports whether a BPF capture
backend is present. Base scan mode is the supported macOS path in this release;
validate full monitor on the exact adapter before production use.

## Run continuously

```bash
sudo mkdir -p /Library/Logs/Wyrm
sudo cp com.wyrm.scan.plist /Library/LaunchDaemons/com.wyrm.scan.plist
sudo chown root:wheel /Library/LaunchDaemons/com.wyrm.scan.plist
sudo launchctl load -w /Library/LaunchDaemons/com.wyrm.scan.plist
```

The job runs `wyrm scan --loop --interval 60` and logs to
`/Library/Logs/Wyrm/`. Adjust the `wyrm` path in the plist if you installed
into a virtualenv.
