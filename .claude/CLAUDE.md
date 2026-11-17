# network-manager

TUI network manager for Ubuntu covering all networking: devices, Wi-Fi, wired, VPN, hotspot, DNS/IP, diagnostics, traffic, automation. Sibling of `../bluetooth-manager` and `../audio-manager` — keep the same stack, structure, UI look, keys, tray mode and code style; reuse their code where possible (read their `.claude/CLAUDE.md`, `src/`, README first; audio-manager is the newest/most complete).

## Features
- Devices: list all (wired, Wi-Fi, bridge, bond, VLAN, tun, WireGuard), state, MAC, speed/duplex, driver; connect/disconnect, managed toggle, MAC randomization; airplane/rfkill toggles (Wi-Fi, WWAN)
- Wi-Fi: scan + list (signal bars, band/channel, security), connect incl. hidden/enterprise (802.1X), forget, autoconnect + priority, hotspot (create/stop), share via terminal QR code
- Connections: full editor — IPv4/IPv6 (auto/manual/link-local/disabled), addresses, gateway, routes, DNS + search domains, MTU, metered, autoconnect, zone; clone/delete/export
- VPN: WireGuard (create, import `.conf`, peers, keys, show handshake/transfer), OpenVPN/L2TP/PPTP/vpnc via NM plugins (import file), connect/disconnect, secrets agent for password/OTP prompts
- Virtual: bridge, bond, VLAN create/edit
- DNS/system: current resolvers (systemd-resolved), per-connection DNS, flush cache, hostname, connectivity check + captive portal
- Diagnostics: ping, traceroute (`mtr`), DNS lookup, port check, public IP + geo, latency graph
- Traffic: per-interface throughput sparklines, session/day totals, data-cap counter for metered links
- Smart rules: auto-VPN on untrusted Wi-Fi, trusted SSID list, VPN kill-switch, wired↔Wi-Fi auto-switch, per-network DNS profiles
- LAN scan: hosts on local subnet (ARP table / neighbour probe; `nmap` optional)

## Stack
- C17, CMake (CLion project)
- NetworkManager via **libnm** (`libnm-dev`, approved; async API on GLib main loop; `NMSecretAgentOld` subclass for secrets) — no `nmcli` output parsing; `nmcli connection import` only if libnm VPN-plugin import is impractical
- UI: notcurses (`libnotcurses-dev`) · Event loop: GLib main loop · D-Bus: GIO GDBus
- `libqrencode` for Wi-Fi QR codes (`qr.c`)
- `--tray` background mode + `gnome-shell-extension/` (uuid `network-manager@wayneos-labs.github.io`), D-Bus iface `io.github.network_manager.Tray` — copy pattern from audio-manager `tray.c` / `gnome-shell-extension/extension.js` (IconName prop, Open, CloseUi, GetMenu `a(usu)`, ActivateMenu)

## Target system
Ubuntu 24.04, NetworkManager 1.46.0, GNOME Shell 46, systemd-resolved. VPN plugins installed: openvpn, l2tp, pptp, vpnc; wireguard-tools. Polkit lets the active user modify connections (no sudo).

## Build
cmake -B build && cmake --build build
./build/network-manager            # TUI;  --tray for background indicator
cmake --install build --prefix ~/.local   # user install incl. .desktop, icons, extension

## Layout (src/)
Done:
- `nm.c` libnm model (`net_` prefix — libnm owns `nm_`; NMClient async, device signals → log, connect/disconnect)
- `wifi.c` networks = APs grouped by SSID (strongest BSS, saved conn via `nm_access_point_filter_connections`), security, scan, radio (`nm_client_dbus_set_property` WirelessEnabled), connect (saved → activate; new → add_and_activate with partial `wireless-security` key-mgmt [+psk]), forget, hidden (wireless.hidden + given security), hotspot (connection id `Hotspot` like GNOME/nmcli: mode ap, band bg, WPA2-CCMP, ipv4 shared; reused via update2, psk read back via get_secrets)
- `agent.c` NMSecretAgentOld subclass (TUI only): psk (wpa-psk/sae), 802.1X password, VPN secrets; several keys per request asked in turn (password first). VPN keys = plugin hints (OpenVPN/vpnc `supports-hints`; `x-vpn-message:` = prompt text, e.g. OTP) else data `<key>-flags` with AGENT_OWNED|NOT_SAVED and not NOT_REQUIRED, fallback `password`; reply `{"vpn": {"secrets": a{ss}}}`; `challenge-response` shown visibly. Prompt tag `secret:<path>:<setting>` for cancel. Header `<nm-secret-agent-old.h>` is not in `NetworkManager.h`
- `conn.c` saved connections: list (active first), type labels, activate/deactivate/delete; editing on a `nm_simple_connection_new_clone` copy (method, addresses, gateway, DNS, search, ignore-auto-dns per family) → `conn_save`: verify + update2 TO_DISK (stored secrets survive an update without them — tested) + optional `nm_device_reapply_async(dev, NULL…)` for live apply (NM refuses some keys, e.g. `wireguard.mtu` → logged as "reconnect"); also routes (`dest/prefix [via gw] [metric n]`), MTU (wired/wireless/wireguard setting), metered, autoconnect + priority
- `wg.c` WireGuard: import via `nm_conn_wireguard_import` (autoconnect off; refuses a 2nd profile for the same interface), iface transfer from sysfs; per-peer handshake/transfer only via `sudo -n /usr/bin/wg show <if> dump` when setting `wg_sudo` is on (kernel needs CAP_NET_ADMIN; tried every 5 s while shown, stops after one refusal). Peers/endpoint/allowed IPs from NMSettingWireGuard. Create (`W` wizard → `wg_create`): key pair via `wg genkey`/`wg pubkey` in a GTask worker thread (libnm has no Curve25519; works unprivileged; validation stays sync, `done` callback gets the public key), private key system-owned, addresses split per family (family without one = disabled), optional peer (keepalive 25 with endpoint), autoconnect off. Own public key in details = `wg pubkey` of the private key from get_secrets (cached per UUID)
- WireGuard peers (`p`): `wg_peer_set`/`wg_peer_remove` **read the secrets first (get_secrets → `nm_connection_update_secrets` on the copy while it still has all peers), then change peers and save with secrets** — NM 1.46 dropped ALL WireGuard secrets (private key too) when a peer was removed via an update without secrets. Editing an existing peer keeps its stored preshared key. Peers are addressed by **public key** everywhere (menus, `wg_peer_set/remove`), never by index: positions shift while async saves run. Plain editor saves (no peer change) keep secrets (tested)
- `traffic.c` samples `/sys/class/net/*/statistics/{rx,tx}_bytes` every second in the TUI: 120 s rings (bytes/s), peak, session totals (counter going down = interface recreated), since-up = kernel counters. Traffic view (`4`): rates + 12 s sparkline per device (`nm_device_get_ip_iface`), details = 4-row graphs. No per-day totals yet (would need persistence shared with the tray)
- `ui.c` `braille_graph()` for traffic and ping, like bluetooth-manager's sparkline (2 samples per cell, 4 dots per row from the bottom; negative = lost ping = full column, cell in `lost_col`). Wi-Fi signal = bluetooth-manager's 4 × `━` with green/yellow/peach/red. Header "Wi-Fi on/off" is a link sending `w`
- `vpn.c` import (`I`): wg-quick (`[Interface]`+`PrivateKey`) → `wg_import`, else each `nm_vpn_plugin_info_list_load()` plugin with IMPORT capability (core .so, no GTK) until one accepts; refuses a duplicate id; autoconnect off; `nm_connection_normalize`. OpenVPN import copies inline certs to `~/.cert/nm-openvpn/` (delete test ones). Importers here: openvpn, vpnc, l2tp (pptp can't import)
- `main.c` routes GLib log output (plugins `g_message`, libnm criticals) to the event log while the TUI runs
- `diag.c` Diagnostics (`5`): ping (`-c 30 -i 0.5 -O -n -W 2 --`; reply times → `values` for the latency graph, "no answer yet" = lost), mtr (`--report --report-wide --show-ips -c 5 --`, ~10 s), DNS via GResolver (A/AAAA, MX, NS, TXT; PTR for addresses), TCP port check via GSocketClient (5 s), connectivity / captive portal via `nm_client_check_connectivity_async` (NM's check URI; also logged + shown in the header when NM's own checks see a portal), public IP via curl (api.ipify.org v4/v6, ipinfo.io JSON picked by regex). argv, never a shell; stale callbacks of a restarted run are dropped by `G_IO_ERROR_CANCELLED` / process identity (diag_run always cancels the old cancellable). ping/mtr are summarized only when both the process exited and stdout hit EOF — they print their statistics right before exiting
- `lan.c` LAN scan (view `6`, auto on first visit): UDP packet to port 9 of every address (subnet capped at /22) makes the kernel ARP-resolve it; after 2.5 s complete entries (flags 0x2) of that interface from `/proc/net/arp`. Self + gateway marked, names via reverse DNS, vendors from `/usr/share/nmap/nmap-mac-prefixes` (parsed in a worker thread on the first scan, filled in when ready; newer prefixes unknown; IEEE oui.txt is no better), locally administered MAC → "randomized MAC". Ports per host (`n`; `p` is WireGuard peers): `nmap -F -T4 -Pn --` (connect scan, no root). Host menu jumps to Diagnostics ping/mtr (`ui_select_key`)
- `ui.c` builds the visible list once per frame (`frame_list`), reused by list, selection and details
- Editor shows IPv4/IPv6 rows only if the profile has those settings (bridge/bond ports may not; `conn_ip()` creates them, which then fails verification)
- WPA passwords: always `nm_utils_wpa_psk_valid()` (8–63 bytes or 64 hex), never character counts
- `ui.c` views Devices · Wi-Fi · Connections · Traffic · Diagnostics · LAN (per-view selection by key: iface / SSID / UUID / iface / tool name / IP), details, header tabs, per-view footer, modals (+ `ui_secret` dots, `ui_close_tag`), mouse
- `main.c` log, keys, item menu, IP/DNS editor (one menu, both families, Save / Save and apply / Discard), `--share SSID` / `--share-hotspot`, D-Bus `io.github.network_manager.UI` `Share(s)` at `/io/github/network_manager/UI` ("" = hotspot), Wi-Fi password prompt before new secured connects, settings, loop · `config.c` `[settings]` bools
- `tray.c` `--tray`: icon `network-manager[-offline]-symbolic`, menu = Wi-Fi switch, hotspot switch (`wifi_hotspot_resume`: saved one or hostname + random password) + share, networks (unsaved secured → NM asks an agent, i.e. GNOME Shell's dialog) + share current, wired switches, VPN switches (vpn + wireguard types, by UUID; secrets via GNOME Shell's agent, or ours while the TUI runs); share = UI.Share + `RaiseUi` signal if the TUI is open, else spawn it with `--share…` · `gnome-shell-extension/` left click open/raise/close, right click menu, raises the window on `RaiseUi`
- `qr.c` `WIFI:T:…;S:…;P:…;H:true;;` text (escapes `\ ; , : "`) + libqrencode → `ui_info_qr` draws it with ▀ half blocks, real black/white; share = saved password via `wifi_saved_password` (get_secrets), open networks directly, hotspot via its menu
- `data/` icons + `.desktop.in`; CMake installs binary, icons, extension, .desktop

Planned:
- connection editor: zone, clone, import/export · WireGuard preshared keys in the UI · enterprise Wi-Fi
- traffic: per-day totals, data cap for metered links
- `smart.c` rules (shared by TUI + tray; pause in tray while TUI owns `…UI` name, like audio-manager)

## Notes
- Config: `~/.config/network-manager/config.ini` · log: `~/.local/state/network-manager/events.log`
- Name clashes with Ubuntu's `network-manager` package (daemon binary is `NetworkManager`) — fine for the binary, never package under that name.
- Don't break the live wired link (enp7s0) or WireGuard `SOLLOG` while testing — use test connections (`nmcli con add type dummy ifname nmtest0 …` works well for the editor; delete afterwards).
- Wi-Fi `wlp6s0` (Intel AC 3168, iwlwifi): switching the radio on once crashed the driver (registers `ffffffff`, INIT ucode -5) → stuck "unavailable" until reboot; module reload didn't help. Ask before toggling the radio. Hotspot (AP mode) works; delete test `Hotspot` connections afterwards.
- Stopping the tray in tests: `pkill -f "bin/network-manager --tray"` also matches the shell running it — anchor it: `pgrep -f "^$HOME/.local/bin/network-manager --tray$"`.
- Running a second `--tray` opens the TUI in gnome-terminal (by design) — mind that when testing the tray.
- Test the tray headless with `gdbus call --session --dest io.github.network_manager.Tray --object-path /io/github/network_manager/Tray --method io.github.network_manager.Tray.GetMenu`.
- **NM 1.46 on Ubuntu crashes (assertion `nm-settings-utils.c:103`, systemd restarts it) when a second profile with the same interface name is added** — netplan-integration bug class (LP #2038811). Never add duplicates in tests. NM also leaves `/etc/netplan/90-NM-<uuid>.yaml` behind (root-only cleanup).
- No `nm_device_get_ifindex` in libnm: identify devices by iface name.
- Port-scan only this machine in tests, never other LAN devices without asking.
- Never print WireGuard private keys in tests: compare `nmcli -s -g wireguard.private-key con show X | wg pubkey` against the expected public key (base64 ends in `=`: use `cut -d= -f2-`).
- QR check: write the `Qr` as PGM in a harness and decode with `python3 -I` + `cv2.QRCodeDetector` (installed).
- Harness pitfall (bit twice): `f(..., call(&e), e)` reads `e` before the call fills it — evaluate the call first.
- Harness trick for static functions: `#include "…/src/wifi.c"` in a scratch file, stub `app_log`/`app_dirty`, check with `nm_connection_verify()`.
- TUI can't run headless (`script`, no tmux): notcurses init blocks on terminal queries. Test the model with a scratch harness linking `nm.c`.
- notcurses 3.0.7: lone Esc arrives as Alt+next key (see bluetooth-manager `main.c`).
- New deps need approval. Keep NM logic separable from UI.
- Look per app: Catppuccin Mocha text/semantic colors, base shades (`C_BG/SURF/HOVER/SEL/BORDER`) tinted per app — network teal, bluetooth deep blue, audio plum. App icons are flat glyphs without background in the app hue (network `#2190a4`, bluetooth `#3584e4`, audio `#9141ac`).
