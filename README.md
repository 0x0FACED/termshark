# Termshark

[![CI](https://github.com/0x0FACED/termshark/actions/workflows/go.yml/badge.svg)](https://github.com/0x0FACED/termshark/actions/workflows/go.yml)
[![Release](https://img.shields.io/github/v/release/0x0FACED/termshark)](https://github.com/0x0FACED/termshark/releases)
[![License: MIT](https://img.shields.io/github/license/0x0FACED/termshark.svg?color=yellow)](LICENSE)

**Wireshark-style packet analysis right inside your terminal.**

Inspect `.pcap`/`.pcapng` files, sniff live network interfaces, filter traffic with Wireshark display filters, and follow TCP/UDP streams — locally or over SSH, without copying multi-gigabyte captures back to your desktop.

**v2.6.0 is out now!** Built around a modern **Bubble Tea v2** terminal UI with built-in color themes, an interactive interface picker, a floating Command Palette, and Vim-style visual packet copying. See the [Changelog](CHANGELOG.md) for everything new.

![Termshark v2.6.0 Demo](docs/images/demo.gif)

---

## Why Termshark?

- **Built for remote servers & terminal workflows** — debug production traffic directly over SSH with full keyboard, Vim-motion, and mouse support.
- **No manual interface guessing** — run `termshark` without arguments to pick a capture interface from a clean interactive list and jump straight into live capture.
- **Real Wireshark filters with live autocomplete** — press `/` to write display filters (`http`, `dns`, `tcp.port == 443`) with field suggestions, type hints, and instant validation.
- **Three synchronized views** — browse packets in the Packet List, inspect decoded layers in the Protocol Tree, and jump straight to raw bytes in the Hex/ASCII pane.
- **Fast live capture UX** — follow incoming packets with **AutoScroll** (`a` to toggle on/off anytime) without falling behind or tripping over noisy mid-write errors.
- **Deep inspection tools** — Follow Stream (`F`), Conversations (`V`), Capture Properties (`I`), packet search (`Ctrl+F`), and packet bookmarks (`m` / `'`).
- **Effortless terminal clipboard** — press `y` to copy a single packet, an exact visual range (`j`/`k` or click), a protocol subtree, or raw bytes. Works out of the box with **Wayland (`wl-copy`)**, **X11 (`xclip`/`xsel`)**, **macOS (`pbcopy`)**, **Windows (`clip`)**, and **`osc52`** over SSH.
- **Make it yours** — switch between built-in themes (`catppuccin`, `tokyo-night`, `gruvbox`, `nord`, `dracula`, `kanagawa`, `monokai`, `onedark`, `rose-pine`, `solarized`, `base16`), customize visible columns (`:columns`), or save configuration profiles (`:profile`).

---

## Requirements

Termshark uses **`tshark`** (part of [Wireshark](https://www.wireshark.org/)) under the hood to capture and dissect packets. Make sure `tshark` is installed and available in your `PATH`:

```bash
# Ubuntu / Debian
sudo apt install tshark

# Fedora / RHEL
sudo dnf install wireshark-cli

# Arch Linux
sudo pacman -S wireshark-cli

# macOS (Homebrew)
brew install wireshark
```

> **Tip:** To sniff live interfaces on Linux without `root`, configure non-root capture permissions when installing `tshark` (or add your user to the `wireshark` group).

---

## Installation

### Linux and macOS (recommended)

Install the latest release into `~/.local/bin` without `sudo` (automatically verifies SHA-256 checksums):

```bash
curl -fsSL https://raw.githubusercontent.com/0x0FACED/termshark/master/install.sh | sh
```

Install a specific version (for example `v2.6.0`) or choose a custom install directory:

```bash
curl -fsSL https://raw.githubusercontent.com/0x0FACED/termshark/master/install.sh | sh -s -- --version v2.6.0
curl -fsSL https://raw.githubusercontent.com/0x0FACED/termshark/master/install.sh | sh -s -- --dir ~/bin
```

### Windows

Download the `.zip` build from [GitHub Releases](https://github.com/0x0FACED/termshark/releases) (with SHA-256 verification against `checksums.txt`):

```powershell
$ver = "2.6.0"
$zip = "termshark_${ver}_windows_x64.zip"
$base = "https://github.com/0x0FACED/termshark/releases/download/v${ver}"
Invoke-WebRequest "$base/$zip" -OutFile $zip
Invoke-WebRequest "$base/checksums.txt" -OutFile checksums.txt
$expected = (Select-String -Path checksums.txt -Pattern "\s+$zip$").Line.Split()[0].ToLower()
$actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 mismatch" }
Expand-Archive $zip -DestinationPath "$env:LOCALAPPDATA\Programs\termshark" -Force
```

Add `"$env:LOCALAPPDATA\Programs\termshark\termshark_${ver}_windows_x64"` (or move `termshark.exe`) to your `PATH`, and make sure [Wireshark](https://www.wireshark.org/download.html) (`tshark.exe`) is on `PATH`.

### From Source (Go 1.26+)

```bash
go install github.com/0x0FACED/termshark/v2/cmd/termshark@latest
```

Ensure `~/go/bin` is in your `PATH`.

---

## Quick Start

```bash
# Open the interactive interface picker and start a live capture
termshark

# Inspect an existing capture file
termshark -r capture.pcap

# Sniff on a specific interface with a capture filter
termshark -i eth0 "port 443"

# Open a capture with an initial Wireshark display filter
termshark -r capture.pcap -Y "dns || http"

# Pipe packets directly from tcpdump or another tool
tcpdump -i eth0 -w - | termshark -r -
```

Run `termshark -h` for all command-line flags. Need the classic frontend? Start with `termshark --ui=gowid`.

---

## Essential Shortcuts & Commands

Press **`?`** anytime inside Termshark for the full interactive cheat sheet.

### Navigation & Panes

| Key | Action |
| --- | --- |
| `Tab` or `1` / `2` / `3` | Switch between Packet List, Protocol Tree, and Hex panes |
| `j` / `k` / `↑` / `↓` | Move selection (`gg` / `G` for top / bottom, `:<num>` for row) |
| `\|` / `\` | Cycle through 3 pane layouts / zoom active pane |
| `+`/`-` and `<`/`>` | Resize pane splits (`Ctrl+w =` resets layout) |
| `m<a-z>` / `'<a-z>` | Set / jump to packet marks (`''` jumps back) |
| `q` / `ZZ` | Quit (`q` asks for confirmation; `ZZ` quits immediately) |

### Capture, Filtering & Analysis

| Key | Action |
| --- | --- |
| `/` | Focus display filter bar (autocomplete + type hints) |
| `Ctrl+F`, then `n` / `N` | Search across Packet List, Protocol Tree, or Hex bytes |
| `a` | Toggle **AutoScroll** on/off during live capture |
| `x` / `c` / `R` | Stop / clear / restart live capture |
| `F` | **Follow Stream** (TCP/UDP payload in ASCII, Hex, or Raw) |
| `V` | **Conversations** (IP/TCP/UDP/Ethernet stats & quick filters) |
| `I` | **Capture Info** (`capinfos` summary) |

### Copying Packets (`y`)

Press **`y`** in any pane to enter Copy Mode, then press **`Enter`** (or **`Ctrl+C`**) to copy:

- **Packet List:** press `j`/`k` (or click a row) to select an exact range of packets (`1..N`), `o`/`v` to flip the selection anchor, or `a` to select all loaded rows.
- **Protocol Tree / Hex:** use `←` / `→` to widen or narrow the selected field/layer/bytes.
- **Clipboard backend:** auto-detected (`wl-copy`, `xclip`, `xsel`, `pbcopy`, `clip`), or switch anytime via `:set copy-command <auto|wl-copy|xclip|xsel|osc52>`.

### Command Palette (`:`)

Press **`:`** to open the floating Command Palette with completions and descriptions:

- `:theme <name>` / `:set dark-mode <on|off>` — switch color theme (`catppuccin`, `tokyo-night`, `gruvbox`, `nord`, `dracula`, `kanagawa`, `monokai`, `onedark`, `rose-pine`, `solarized`, `base16`, `default`)
- `:set auto-scroll <on|off>` / `:set packet-colors <on|off>` — toggle live autoscroll or Wireshark row colors
- `:set copy-command <preset|cmd>` — choose clipboard backend (`auto`, `wl-copy`, `xclip`, `xsel`, `osc52`, or custom command)
- `:columns` — customize visible Packet List columns
- `:profile <use|create|delete|link>` — manage Termshark profiles
- `:load <path>` / `:recents` — open another capture file
- `:wormhole` — send the current pcap securely via `magic-wormhole`
- `:help [topic]` — view help (`ui`, `vim`, `cmdline`, `set`, `map`, `copy`)

---

## Documentation

- [User Guide](docs/UserGuide.md)
- [FAQ](docs/FAQ.md)
- [Changelog](CHANGELOG.md)
- [Downloads & Checksums](https://github.com/0x0FACED/termshark/releases)

---

## Upstream & Contributors

Termshark was originally created by **Graham Clark** ([gcla/termshark](https://github.com/gcla/termshark)). This fork continues active development with the Bubble Tea v2 UI, new themes, live-capture optimizations, and modern clipboard workflows.

Thanks to everyone who has contributed code, packaging, ideas, and bug reports!

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tr>
    <td align="center"><a href="https://swit.sh"><img src="https://avatars0.githubusercontent.com/u/10995145?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Ross Jacobs</b></sub></a><br /><a href="https://github.com/gcla/termshark/commits?author=pocc" title="Code">💻</a> <a href="https://github.com/gcla/termshark/issues?q=author%3Apocc" title="Bug reports">🐛</a> <a href="#userTesting-pocc" title="User Testing">📓</a></td>
    <td align="center"><a href="https://github.com/Hongarc"><img src="https://avatars1.githubusercontent.com/u/19208123?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Hongarc</b></sub></a><br /><a href="https://github.com/gcla/termshark/commits?author=Hongarc" title="Documentation">📖</a></td>
    <td align="center"><a href="https://github.com/zi0r"><img src="https://avatars0.githubusercontent.com/u/1676702?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Ryan Steinmetz</b></sub></a><br /><a href="#platform-zi0r" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="https://søb.org/"><img src="https://avatars2.githubusercontent.com/u/8722223?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Nicolai Søborg</b></sub></a><br /><a href="#platform-NicolaiSoeborg" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="https://qulogic.gitlab.io/"><img src="https://avatars2.githubusercontent.com/u/302469?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Elliott Sales de Andrade</b></sub></a><br /><a href="https://github.com/gcla/termshark/commits?author=QuLogic" title="Code">💻</a></td>
    <td align="center"><a href="http://rski.github.io"><img src="https://avatars2.githubusercontent.com/u/2960312?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Romanos</b></sub></a><br /><a href="https://github.com/gcla/termshark/commits?author=rski" title="Code">💻</a></td>
    <td align="center"><a href="https://github.com/denyspozniak"><img src="https://avatars0.githubusercontent.com/u/22612345?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Denys</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Adenyspozniak" title="Bug reports">🐛</a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/jerry73204"><img src="https://avatars1.githubusercontent.com/u/7629150?v=4?s=100" width="100px;" alt=""/><br /><sub><b>jerry73204</b></sub></a><br /><a href="#platform-jerry73204" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="http://thann.github.com"><img src="https://avatars1.githubusercontent.com/u/578515?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Jon Knapp</b></sub></a><br /><a href="#platform-Thann" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="https://github.com/mharjac"><img src="https://avatars2.githubusercontent.com/u/2997453?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Mario Harjac</b></sub></a><br /><a href="#platform-mharjac" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="https://github.com/abenson"><img src="https://avatars1.githubusercontent.com/u/227317?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Andrew Benson</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Aabenson" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/sagis-tikal"><img src="https://avatars2.githubusercontent.com/u/46102019?v=4?s=100" width="100px;" alt=""/><br /><sub><b>sagis-tikal</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Asagis-tikal" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/punkymaniac"><img src="https://avatars2.githubusercontent.com/u/9916797?v=4?s=100" width="100px;" alt=""/><br /><sub><b>punkymaniac</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Apunkymaniac" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/msenturk"><img src="https://avatars3.githubusercontent.com/u/9482568?v=4?s=100" width="100px;" alt=""/><br /><sub><b>msenturk</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Amsenturk" title="Bug reports">🐛</a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/szuecs"><img src="https://avatars3.githubusercontent.com/u/50872?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Sandor Szücs</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Aszuecs" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/dawidd6"><img src="https://avatars1.githubusercontent.com/u/9713907?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Dawid Dziurla</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Adawidd6" title="Bug reports">🐛</a> <a href="#platform-dawidd6" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="https://github.com/jJit0"><img src="https://avatars1.githubusercontent.com/u/23521148?v=4?s=100" width="100px;" alt=""/><br /><sub><b>jJit0</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3AjJit0" title="Bug reports">🐛</a></td>
    <td align="center"><a href="http://colinrogers001.com"><img src="https://avatars3.githubusercontent.com/u/20195547?v=4?s=100" width="100px;" alt=""/><br /><sub><b>inzel</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Ainzel" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/thejerrod"><img src="https://avatars1.githubusercontent.com/u/25254103?v=4?s=100" width="100px;" alt=""/><br /><sub><b>thejerrod</b></sub></a><br /><a href="#ideas-thejerrod" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/gdluca"><img src="https://avatars3.githubusercontent.com/u/12004506?v=4?s=100" width="100px;" alt=""/><br /><sub><b>gdluca</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Agdluca" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/winpat"><img src="https://avatars2.githubusercontent.com/u/6016963?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Patrick Winter</b></sub></a><br /><a href="#platform-winpat" title="Packaging/porting to new platform">📦</a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/RobertLarsen"><img src="https://avatars0.githubusercontent.com/u/795303?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Robert Larsen</b></sub></a><br /><a href="#ideas-RobertLarsen" title="Ideas, Planning, & Feedback">🤔</a> <a href="#userTesting-RobertLarsen" title="User Testing">📓</a></td>
    <td align="center"><a href="https://mingrammer.com"><img src="https://avatars0.githubusercontent.com/u/6178510?v=4?s=100" width="100px;" alt=""/><br /><sub><b>MinJae Kwon</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Amingrammer" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/the-c0d3r"><img src="https://avatars2.githubusercontent.com/u/4526565?v=4?s=100" width="100px;" alt=""/><br /><sub><b>the-c0d3r</b></sub></a><br /><a href="#ideas-the-c0d3r" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/gvanem"><img src="https://avatars0.githubusercontent.com/u/945271?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Gisle Vanem</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Agvanem" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/hook-s3c"><img src="https://avatars1.githubusercontent.com/u/31825993?v=4?s=100" width="100px;" alt=""/><br /><sub><b>hook</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Ahook-s3c" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://twitter.com/_lennart"><img src="https://avatars0.githubusercontent.com/u/35022?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Lennart Koopmann</b></sub></a><br /><a href="#ideas-lennartkoopmann" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://keybase.io/cfernandez"><img src="https://avatars1.githubusercontent.com/u/5316229?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Fernandez, ReK2</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3AReK2Fernandez" title="Bug reports">🐛</a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/mazball"><img src="https://avatars2.githubusercontent.com/u/22456251?v=4?s=100" width="100px;" alt=""/><br /><sub><b>mazball</b></sub></a><br /><a href="#ideas-mazball" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/wfailla"><img src="https://avatars1.githubusercontent.com/u/5494665?v=4?s=100" width="100px;" alt=""/><br /><sub><b>wfailla</b></sub></a><br /><a href="#ideas-wfailla" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/rongyi"><img src="https://avatars3.githubusercontent.com/u/1034762?v=4?s=100" width="100px;" alt=""/><br /><sub><b>荣怡</b></sub></a><br /><a href="#ideas-rongyi" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/thebyrdman-git"><img src="https://avatars1.githubusercontent.com/u/55452713?v=4?s=100" width="100px;" alt=""/><br /><sub><b>thebyrdman-git</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Athebyrdman-git" title="Bug reports">🐛</a></td>
    <td align="center"><a href="http://www.mi.fu-berlin.de/en/inf/groups/ilab/members/mosig.html"><img src="https://avatars2.githubusercontent.com/u/32590522?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Clemens Mosig</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Acmosig" title="Bug reports">🐛</a></td>
    <td align="center"><a href="http://www.cipherdyne.org/"><img src="https://avatars3.githubusercontent.com/u/380228?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Michael Rash</b></sub></a><br /><a href="#userTesting-mrash" title="User Testing">📓</a></td>
    <td align="center"><a href="https://github.com/joelparker"><img src="https://avatars3.githubusercontent.com/u/136451?v=4?s=100" width="100px;" alt=""/><br /><sub><b>joelparker</b></sub></a><br /><a href="#userTesting-joelparker" title="User Testing">📓</a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/dragosmaftei"><img src="https://avatars1.githubusercontent.com/u/15351028?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Dragos Maftei</b></sub></a><br /><a href="#ideas-dragosmaftei" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="http://www.giassa.net"><img src="https://avatars1.githubusercontent.com/u/8325672?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Matthew Giassa</b></sub></a><br /><a href="#ideas-IAXES" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/sean-abbott"><img src="https://avatars0.githubusercontent.com/u/1402071?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Sean Abbott</b></sub></a><br /><a href="#platform-sean-abbott" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="http://www.linsong.org"><img src="https://avatars1.githubusercontent.com/u/36017?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Vincent Wang</b></sub></a><br /><a href="#ideas-linsong" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/Piping"><img src="https://avatars3.githubusercontent.com/u/12042284?v=4?s=100" width="100px;" alt=""/><br /><sub><b>piping</b></sub></a><br /><a href="#ideas-Piping" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/kevinhwang91"><img src="https://avatars0.githubusercontent.com/u/17562139?v=4?s=100" width="100px;" alt=""/><br /><sub><b>kevinhwang91</b></sub></a><br /><a href="#ideas-kevinhwang91" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/gcla/termshark/issues?q=author%3Akevinhwang91" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://jbo.io"><img src="https://avatars0.githubusercontent.com/u/936126?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Justin Overfelt</b></sub></a><br /><a href="#ideas-jboverfelt" title="Ideas, Planning, & Feedback">🤔</a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/loudsong"><img src="https://avatars3.githubusercontent.com/u/1447613?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Anthony</b></sub></a><br /><a href="#ideas-loudsong" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/basondole"><img src="https://avatars2.githubusercontent.com/u/50369643?v=4?s=100" width="100px;" alt=""/><br /><sub><b>basondole</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Abasondole" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/zoulja"><img src="https://avatars1.githubusercontent.com/u/10187203?v=4?s=100" width="100px;" alt=""/><br /><sub><b>zoulja</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Azoulja" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/freddii"><img src="https://avatars.githubusercontent.com/u/7213207?v=4?s=100" width="100px;" alt=""/><br /><sub><b>freddii</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Afreddii" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/thordy"><img src="https://avatars.githubusercontent.com/u/1622278?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Thord Setsaas</b></sub></a><br /><a href="https://github.com/gcla/termshark/commits?author=thordy" title="Documentation">📖</a></td>
    <td align="center"><a href="https://github.com/deliciouslytyped"><img src="https://avatars.githubusercontent.com/u/47436522?v=4?s=100" width="100px;" alt=""/><br /><sub><b>deliciouslytyped</b></sub></a><br /><a href="https://github.com/gcla/termshark/issues?q=author%3Adeliciouslytyped" title="Bug reports">🐛</a></td>
    <td align="center"><a href="https://github.com/factorion"><img src="https://avatars.githubusercontent.com/u/40322086?v=4?s=100" width="100px;" alt=""/><br /><sub><b>factorion</b></sub></a><br /><a href="#platform-factorion" title="Packaging/porting to new platform">📦</a></td>
  </tr>
  <tr>
    <td align="center"><a href="https://github.com/herbygillot"><img src="https://avatars.githubusercontent.com/u/618376?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Herby Gillot</b></sub></a><br /><a href="#platform-herbygillot" title="Packaging/porting to new platform">📦</a></td>
    <td align="center"><a href="https://github.com/nmeum"><img src="https://avatars.githubusercontent.com/u/2326560?v=4?s=100" width="100px;" alt=""/><br /><sub><b>nmeum</b></sub></a><br /><a href="#ideas-nmeum" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://deftly.net"><img src="https://avatars.githubusercontent.com/u/68368?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Aaron Bieber</b></sub></a><br /><a href="#ideas-qbit" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/elig0n"><img src="https://avatars.githubusercontent.com/u/31196036?v=4?s=100" width="100px;" alt=""/><br /><sub><b>elig0n</b></sub></a><br /><a href="#ideas-elig0n" title="Ideas, Planning, & Feedback">🤔</a></td>
    <td align="center"><a href="https://github.com/luzpaz"><img src="https://avatars.githubusercontent.com/u/4140247?v=4?s=100" width="100px;" alt=""/><br /><sub><b>luzpaz</b></sub></a><br /><a href="https://github.com/gcla/termshark/commits?author=luzpaz" title="Documentation">📖</a></td>
    <td align="center"><a href="https://github.com/uzxmx"><img src="https://avatars.githubusercontent.com/u/2149136?v=4?s=100" width="100px;" alt=""/><br /><sub><b>uzxmx</b></sub></a><br /><a href="https://github.com/gcla/termshark/commits?author=uzxmx" title="Code">💻</a></td>
  </tr>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

## Contact & License

- Original author: Graham Clark (grclark@gmail.com)
- Fork & releases: [0x0FACED/termshark](https://github.com/0x0FACED/termshark)
- Licensed under the [MIT License](LICENSE)
