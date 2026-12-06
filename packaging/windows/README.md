# Wyrm on Windows (base mode)

Wyrm base mode uses the native Windows WLAN scan (`netsh wlan show networks`)
and does not require Npcap, a kernel driver, or administrator rights.

## Install

```powershell
py -3 -m pip install wyrm
wyrm init
wyrm capabilities
wyrm scan --once
```

`wyrm scan` prints the AP inventory and any rogue/evil-twin findings. To send
findings to Ocelli, configure the sink:

```powershell
wyrm config ocelli --url https://ocelli.example:6969 --token <token> --host <sensor-host>
wyrm scan --once
```

## Full monitor mode

Full raw-frame detection requires:

1. Npcap installed with raw 802.11 support,
2. a supported adapter/driver (see `wyrm capabilities` and the release adapter
   matrix),
3. `tshark` on `PATH`.

If those are present, `wyrm capabilities` reports the `npcap` capture backend.
If not, base mode still runs. It can see APs and rogue/evil-twin conditions,
but it cannot see deauth/probe/beacon floods without monitor frames.

The full monitor supervisor is Linux-first. Windows full capture is
adapter/driver-dependent and must be validated against the tested adapter
matrix before production use; base scan mode is the supported default.

## Run continuously

Use the WinSW template in this directory. Put `wyrm-scan-service.xml` next to
`WinSW.exe` (rename both to the same base name), then:

```powershell
.\wyrm-scan-service.exe install
.\wyrm-scan-service.exe start
```

The service runs `wyrm scan --loop --interval 60`. Logs go to the WinSW log
directory.
