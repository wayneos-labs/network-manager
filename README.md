# network-manager

Interactive terminal network manager for Ubuntu. Talks to NetworkManager through libnm and covers devices, Wi-Fi (incl. hotspot and QR sharing), saved connections with an IP/DNS editor, WireGuard, live traffic, diagnostics and a LAN scan in one place — plus a top-bar icon for GNOME.

## Features

- **Six views** (`Tab`, `Shift+Tab`, `1`–`6` or click a header tab): Devices, Wi-Fi, Connections, Traffic, Diagnostics, LAN. Lists update live; active items are marked `●` and sorted first.
- **Devices**: every NetworkManager device with state, the reason for it ("Device is now managed", "Secrets were required, but not provided", …), connection, driver, firmware, MAC, MTU, link speed and IPv4/IPv6 addresses, gateway and DNS. Connect (`c`) and disconnect (`d`).
- **Wi-Fi**: networks grouped by name (strongest access point shown) with signal bars, band, security and saved state. Connect (`c`) — new secured networks ask for the password, later requests from NetworkManager (e.g. a wrong password) are answered by the built-in secret agent in the same window. Disconnect (`d`), forget (`f`), hidden networks (`h`), Wi-Fi on/off (`w`, or click "Wi-Fi on/off" in the header), rescan (`s`).
- **Hotspot** (`H`): share this machine's connection as a WPA2 access point; name and a random password are proposed. Saved as connection "Hotspot", the same one GNOME Settings and `nmcli` use. While it runs, `H` stops it or shows name, password and QR code.
- **QR share** (`S`): show a saved or open Wi-Fi network (or the hotspot) as a QR code that phone cameras join directly.
- **Connections**: all saved connections (Ethernet, Wi-Fi, WireGuard, VPN, bridges, …) with type, state, device, autoconnect, file and IP settings. Activate (`c`), deactivate (`d`), delete (`X`).
- **Editor** (`e`): autoconnect, autoconnect priority, metered, MTU, and per IPv4/IPv6: method (auto/manual/link-local/shared/disabled, …), addresses, gateway, routes (`dest/prefix [via gw] [metric n]`), DNS servers, search domains, ignore automatic DNS. Changes go to a copy; *Save and apply now* applies them without reconnecting where NetworkManager allows it.
- **VPN import** (`I`): WireGuard `wg-quick` files, and through NetworkManager's VPN plugins OpenVPN (`.ovpn`), L2TP, vpnc and whatever else is installed. Imported connections start with autoconnect off; a second one with the same name is refused.
- **VPN logins**: the built-in secret agent asks for VPN passwords, certificate passwords and one-time codes (OpenVPN challenge, shown with the server's prompt text) in the terminal UI — one prompt after another, codes visible, passwords as dots.
- **WireGuard**: create a connection with a fresh key pair (`W`; shows this side's public key), add/edit/remove peers (`p`). Details show peers, endpoints, allowed IPs and interface traffic; handshakes and per-peer traffic optionally (see [WireGuard handshakes](#wireguard-handshakes)). New and imported connections start with autoconnect off.
- **Traffic**: download/upload rate per interface with a 24 s braille sparkline; the details show two-minute braille graphs, peak, session and since-up totals.
- **Diagnostics**: ping with a braille latency graph (30 packets, two per cell; a lost one is a full red column), traceroute (`mtr`), DNS lookup (A/AAAA, MX, NS, TXT, reverse), TCP port check, connectivity / captive-portal check (NetworkManager's own check), public IP and location. Output streams into the details panel.
- **LAN scan**: hosts on the local subnet with name, MAC and vendor, this machine and the gateway marked, phones with private addresses shown as "randomized MAC"; no root needed. Port scan of a host with `nmap -F`, or jump to ping/traceroute for it.
- **Captive portals** are noticed: logged, shown in the header, and explained by the connectivity check.

## Install a release

Ubuntu 24.04: download the `.deb` from [Releases](https://github.com/wayneos-labs/network-manager/releases) and install it with apt, which also installs the required packages:

```sh
sudo apt install ./network-manager-tui_*_amd64.deb
```

The package is named `network-manager-tui` because `network-manager` is Ubuntu's NetworkManager package. The program is still `network-manager`.

Each release also has a `.tar.gz` for `/usr/local` (`sudo tar -xzf network-manager-*-ubuntu24.04-amd64.tar.gz -C /usr/local`). It installs no dependencies.

## Requirements

Ubuntu 24.04 (or similar) with NetworkManager.

```sh
sudo apt install build-essential cmake pkg-config libglib2.0-dev libnotcurses-core-dev \
                 libnm-dev libqrencode-dev
```

Runtime tools: `wireguard-tools` (WireGuard key generation), `iputils-ping`, `mtr-tiny`, `curl` (public IP), `nmap` (optional: port scans and vendor names).

## Build & install

```sh
cmake -B build
cmake --build build
./build/network-manager          # run from the build directory
sudo cmake --install build       # installs to /usr/local (binary, app-drawer entry, icons, shell extension)
cmake --install build --prefix ~/.local   # or just for your user, no sudo
```

## Usage

```sh
network-manager                       # terminal UI
network-manager --share "My Wi-Fi"    # open with the QR code of a saved or open network
network-manager --share-hotspot       # open with the QR code of the hotspot
```

Use a terminal of at least 72×20 with UTF-8 and true color for the intended look (a QR code needs about 47×28).

See [Keyboard shortcuts](#keyboard-shortcuts) for the full list; `?` shows them inside the app.

**Mouse**: click selects, right-click opens the item menu. The wheel moves through the list, and scrolls the details and the event log when over them. Scrollbars on the right edge of list, details and log can be clicked and dragged. Footer shortcuts, the view tabs and "Wi-Fi on/off" in the header are clickable; clickable elements highlight on hover. In menus, hovering selects and clicking chooses; clicking outside closes. Use Shift+drag to select text.

Changing connections needs no `sudo`: NetworkManager allows the logged-in desktop user (polkit).

## Top-bar indicator (background mode)

```sh
network-manager --tray
```

or start **Network Manager** from the app drawer (installed as `share/applications/network-manager.desktop`). It runs in the background; the top-bar icon comes from the bundled GNOME Shell extension `network-manager@wayneos-labs.github.io`:

- **Left-click**: opens the terminal UI (gnome-terminal, or `x-terminal-emulator`); if it is open but behind other windows, brings it to the front; if it is already in front, closes it.
- **Right-click menu**: open the UI, Wi-Fi switch, hotspot switch (the saved hotspot, or a new one named after this machine) and its QR code, the nearest networks (click connects; GNOME's password dialog asks for new secured ones), *Share … (QR code)* for the network you are on, a switch per wired device, a switch per VPN (OpenVPN, L2TP, WireGuard, …; passwords and one-time codes are asked by GNOME's VPN dialog, or by the terminal UI while it is open), quit.
- **Icon**: up/down arrows, dimmed while not online.
- QR codes need a terminal: the menu shows them in the open terminal UI (and raises it) or opens one.
- Starting it again (e.g. from the app drawer) just opens the terminal UI.

The extension is installed with the program. Enable it once and reload GNOME Shell (X11: Alt+F2, `r`, Enter; Wayland: log out and in):

```sh
gnome-extensions enable network-manager@wayneos-labs.github.io
```

The extension finds the terminal window by its title ("Network Manager"), which the terminal UI sets on start.

## Keyboard shortcuts

### Anywhere

| Key | Action |
|---|---|
| `↑`/`↓` or `k`/`j` | Previous / next item |
| `PgUp`/`PgDn` | Up / down 10 items |
| `Home`/`g` · `End`/`G` | First / last item |
| `J` / `K` | Scroll the details down / up |
| `Tab` / `Shift+Tab` | Next / previous view |
| `1` `2` `3` `4` `5` `6` | Devices · Wi-Fi · Connections · Traffic · Diagnostics · LAN |
| `/` | Search |
| `Esc` | Clear the search |
| `w` | Wi-Fi on / off |
| `s` | Scan (Wi-Fi; in the LAN view: the local network) |
| `h` | Connect to a hidden Wi-Fi network |
| `H` | Hotspot: start, or stop / show it |
| `o` | Settings |
| `?` | Help |
| `q`, `Ctrl+C`, `Ctrl+Q` | Quit |

### Devices

| Key | Action |
|---|---|
| `Enter` / `Space` | Menu: connect / disconnect |
| `c` / `d` | Connect / disconnect |

### Wi-Fi

| Key | Action |
|---|---|
| `Enter` / `Space` | Menu: connect / disconnect, forget, share |
| `c` / `d` | Connect / disconnect |
| `f` | Forget a saved network (asks first) |
| `S` | Share as QR code |

### Connections

| Key | Action |
|---|---|
| `Enter` / `Space` | Menu: activate / deactivate, edit, peers, delete |
| `c` / `d` | Activate / deactivate |
| `e` | Edit autoconnect, priority, metered, MTU, IPv4/IPv6 addresses, gateway, routes, DNS |
| `X` | Delete (asks first) |
| `W` | New WireGuard connection |
| `I` | Import a VPN: WireGuard `.conf`, OpenVPN `.ovpn`, L2TP, vpnc, … |
| `p` | WireGuard peers: add, edit, remove (saved and applied right away) |

### Diagnostics

| Key | Action |
|---|---|
| `Enter` / `Space` | Choose a target and run |
| `r` | Run again with the same target |
| `x` | Stop |

### LAN

| Key | Action |
|---|---|
| `Enter` / `Space` | Menu: scan ports, ping, traceroute |
| `s` | Scan again |
| `i` | Pick the interface / network to scan |
| `n` | Scan the host's 100 most common ports (`nmap -F`) |

### Menus and prompts

| Key | Action |
|---|---|
| `↑`/`↓`, `k`/`j`, `Tab` | Move in a menu |
| `Home` / `End` | First / last item |
| `Enter` or `1`–`9` | Choose |
| `q`, `Esc`, `←`, `Backspace` | Close the menu without choosing |
| `Enter` / `Esc` | Confirm / cancel a text prompt (passwords are shown as dots) |

A single `Esc` only takes effect together with the next key press (a notcurses 3.0.7 limitation); `q` or `←` close menus immediately.

### Top-bar icon

| Action | Effect |
|---|---|
| Left click | Open the terminal UI, raise it, or close it when it is in front |
| Right click | Menu: Wi-Fi and hotspot switches, networks, QR share, wired devices, VPNs, quit |

## Configuration

Settings (`o`) are saved to `~/.config/network-manager/config.ini`:

| Setting | Default |
|---|---|
| Show unmanaged and loopback devices | off |
| WireGuard handshakes via `sudo -n wg` | off |

Connections themselves are stored by NetworkManager (on Ubuntu as netplan files in `/etc/netplan/90-NM-*.yaml`); passwords and keys stay with NetworkManager.

Events shown in the log pane are also written to `~/.local/state/network-manager/events.log` (rotated to `events.log.1` above 1 MiB).

### WireGuard handshakes

The kernel only tells root when a peer last shook hands and how much it transferred. To see that, allow the read-only `wg show` without a password and switch the setting on:

```sh
echo "$USER ALL=(root) NOPASSWD: /usr/bin/wg show * dump" | sudo tee /etc/sudoers.d/network-manager-wg
sudo chmod 440 /etc/sudoers.d/network-manager-wg
```

It is asked every 5 s while an active WireGuard connection is shown; sudo logs each call to the journal. If sudo refuses, the app says so once and stops asking until the setting is switched on again. Interface totals work without it.

## Notes

- Public IP asks `api.ipify.org` and `ipinfo.io`; they see your address. Nothing else is sent anywhere.
- The LAN scan sends one empty UDP packet to every address of the subnet (port 9) and reads the kernel's neighbour table; subnets larger than /22 are limited to the /22 around this machine. Vendor names come from nmap's MAC list, so newer devices may show none.
- WireGuard keys come from `wg genkey` / `wg pubkey`; private keys never leave NetworkManager.
- VPN plugins limit what an import keeps: OpenVPN's importer drops `static-challenge` (one-time codes still work when the server asks during the login), L2TP files carry no password flags (you are asked for the password).
- Two connections for the same interface name are refused: on Ubuntu 24.04, adding a second one made NetworkManager 1.46 crash (netplan integration).
- Peer changes save the WireGuard secrets explicitly — an update without them made NetworkManager drop all of them after a peer was removed.
