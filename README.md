# svsidiscover: Discovery Tool for AMX SVSI by HARMAN

`svsidiscover.py` finds AMX SVSI by HARMAN encoders and decoders on the network and keeps a live log of them: when each device is discovered, when its details change, and when it stops responding.

Like N-Able, it listens for the discovery packets the devices announce and asks devices for their status with `getStatus` over UDP. It reads from devices but never changes anything on them.

![svsidiscover discovering N-Series encoders, decoders and an audio transceiver on another subnet with getStatus](screenshot.png)

## Getting started

The tool needs Python 3.9 or later and nothing else: it uses only the Python standard library, so there are no packages to install. Run it from the directory that contains `svsidiscover.py`:

```shell
python svsidiscover.py
```

On macOS and Linux, use `python3` if `python` is not found.

Press **Enter** at any time to list the devices currently responding, and **Ctrl+C** to quit. The screen shows events as they happen; to show the date and time of each, add `--timestamps`. Nothing is written to disk unless you add `--log` (see [Troubleshooting](#troubleshooting)), so the tool can be run from any directory.

### Running it from any terminal

To run the tool by name from any terminal and folder, without typing its path, install it as a command:

```shell
python svsidiscover.py --install
```

Then open a new terminal and type `svsidiscover`, with any options; Tab completes the name after the first few letters. The command runs `svsidiscover.py` from where it is now, so changes to the script apply straight away. After moving the script, run `--install` again. To remove the command, run `python svsidiscover.py --uninstall`.

| System | What `--install` does |
|---|---|
| macOS and Linux | Adds a link named `svsidiscover` to `~/.local/bin`, the folder pipx and uv also use. If that folder is not on your PATH yet, as on a new Mac, it prints the line to add to your shell's startup file (for example `~/.zshrc`) |
| Windows | Adds a small `svsidiscover.cmd` to `%USERPROFILE%\.local\bin` that runs the script with the `py` launcher, and adds that folder to your user PATH. Works in Command Prompt and PowerShell. After Ctrl+C, Command Prompt may ask `Terminate batch job (Y/N)?`: either answer is fine |

If `XDG_BIN_HOME` is set, the command goes there instead. `--install` never replaces a file it did not make, and `--uninstall` leaves PATH as it is.

## Reading the output

```text
Discovering AMX SVSI by HARMAN devices...
  Local:     announcements to 239.254.12.16:50019 on 172.16.1.85 on en0 (172.16.1.0/24)
  Interval:  10s between rounds
Enter to list devices, Ctrl+C to quit

    #  IP Address      Name                            Model      MAC Address       Serial Number      Firmware     Stream Play Mode
+   1  172.16.1.81     N2622S-8B6DCA                   N2622S     00:19:0B:8B:6D:CA N2622S15601302235  2.0.13       134    live
+   2  172.16.1.80     N2612S-8B725A                   N2612S     00:19:0B:8B:72:5A N2612S15601302819  2.0.13       134    local
```

The header shows what is being discovered:

- **Local**: the network connections listened on for announcements.
- **Targets**: any addresses given with `--target` (see below).
- **Interval**: the pause between rounds of `getStatus` requests.

Lines wider than the window are cut at its edge and end in `…`, so they don't wrap (add `--wrap` to let them wrap). To choose the columns and their order, use `--columns`, for example `--columns ip,name,model,stream` for a narrow window. The columns are `ip`, `name`, `model`, `type`, `mac`, `serial`, `firmware`, `ipmode`, `stream` and `playmode`; all but `type` and `ipmode` are shown by default. The log file always has every column.

The columns come from the device's status:

| Column | From |
|---|---|
| Name | `NAME` (N-Series names can be up to 255 characters; a longer name pushes the rest of its line along) |
| Model | The start of the serial number, for example `N2612S` from `N2612S15601302819` |
| Type | `Encoder` (`SVSI_TXGEN2`) or `Decoder` (`SVSI_RXGEN2`); other device types show their own type. Only with `--columns` |
| MAC Address | `MAC` |
| Serial Number | The serial number after `SVSI_TXGEN2:` or `SVSI_RXGEN2:` |
| Firmware | `rel` (the release version) on units that report it, otherwise `SWVER` |
| IP Mode | `IPMODE`: `DHCP`, `Static` or `Auto IP`. Only with `--columns` |
| Stream | `STREAM`: the stream an encoder sends, or the stream a decoder receives |
| Play Mode | `PLAYMODE`, as the device reports it, for example `live` or `local` |

Each line starts with a mark:

| Mark | Meaning |
|---|---|
| `+` | Device discovered |
| `~` | Device reported new or changed details (name, model, type, MAC address, serial number, firmware, IP mode, stream or play mode) |
| `-` | Device disconnected: not seen for three rounds, and for a device that announces itself, three of its announcement intervals (about 32 seconds by default) |

Because Stream and Play Mode are watched, switching a decoder to another encoder, or between live and local play, shows as a `~` line.

## Listing the devices

Press **Enter** while the tool runs to list every device currently responding. To discover for two rounds (about 20 seconds), print the list once and exit, use `--list`:

```shell
python svsidiscover.py --list
```

## How devices are found

### Announcements on the local networks

N-Series devices send a discovery packet to the multicast address `239.254.12.16`, port `50019`, every 10 seconds (the `discoveryIP`, `discoveryPort` and `discoveryIntervalSec` settings in their status). The tool joins that multicast group on every network connection (Ethernet, Wi-Fi and VPN) and listens. Nothing is sent to these devices: their status is taken from the announcement.

If a device's announcement does not carry its status, the tool asks it for its status with `getStatus` instead (see below), every round.

A device that has discovery packets turned off (`enableDiscoveryPackets:off`) is only found with `--target`.

When a network connection is plugged in, unplugged or changes address, the tool notices within a round, joins the multicast group again on the connections as they are then, and shows the new **Local** line, for example `Network changed: Local: announcements to 239.254.12.16:50019 on 172.16.1.85 on en0 (172.16.1.0/24)`. Devices that were only heard on a connection that went away are reported disconnected once their announcements have been missing for three intervals.

### `getStatus` for other subnets and remote sites

Multicast does not usually pass through routers, so devices on other subnets need `--target`. Each round, the tool sends `getStatus` to every target as a UDP packet to port 50001, as N-Able does, and the devices reply with their status. Targets can be given as:

| Target | Example |
|---|---|
| Single address | `172.16.2.12` |
| Last-octet range | `172.16.3.1-254` |
| Full range | `172.16.3.1-172.16.4.254` |
| Subnet | `172.16.3.0/24` |

Separate several targets with commas, or repeat `--target`:

```shell
python svsidiscover.py --target 172.16.3.1-254,172.16.2.12
python svsidiscover.py --target 172.16.3.0/24 --target 172.16.4.0/24
```

To discover only the targets, for example a remote site over a VPN, without listening on the local networks, add `--no-local`:

```shell
python svsidiscover.py --target 172.16.2.0/24 --no-local
```

A whole range is sent in well under a second, and unused addresses cost nothing, as there is no connection to time out. Devices reply within a fraction of a second. For large ranges you can lengthen the pause between rounds with `--interval` (in seconds, default 10) to send less traffic. Devices are reported disconnected after three rounds without a reply, so a longer interval also means disconnected devices are reported later.

```shell
python svsidiscover.py --target 172.16.0.0/22 --interval 30
```

A device that both announces itself and is a target is not sent `getStatus`: its announcements are enough.

## Control systems

The tool never connects to TCP port 50002, the port control systems (NetLinx, N-Command) use. That port takes one connection at a time, and a new connection from the same computer takes it over. `getStatus` over UDP port 50001 is answered even while a control system holds port 50002, so the tool can run alongside a live system.

## Troubleshooting

If a device does not appear, check that:

- the computer is on the same network as the device, or the device's subnet is given with `--target`;
- the network passes multicast to the computer: on networks with IGMP snooping, an IGMP querier must be active, as N-Series networks need anyway;
- Python is allowed through the firewall. Announcements arrive as incoming UDP on port 50019, and replies to `getStatus` as incoming UDP from port 50001; allow the prompt from macOS or Windows Defender Firewall if one appears;
- for a target, UDP port 50001 is not blocked between the computer and the device.

To keep a log, add `--log`: each run then writes a new log file under `logs/` next to `svsidiscover.py`, for example `logs/svsidiscover-20261215-113523.log`, or in the directory you give, as in `--log ~/svsi-logs`. Its path is shown on the last line when the tool exits. It records every event with its date and time, all columns and the changes, and the network connections listened on. If the drive the log is on becomes unavailable while the tool runs, the tool keeps running; once the drive is back, the log notes from when records are missing.

## Options

| Option | Description |
|---|---|
| `--list` | Discover for two rounds, list the devices, then exit |
| `--target ADDRS` | Also ask these addresses, ranges or subnets for their status with `getStatus` on UDP 50001. Comma-separated and/or repeated |
| `--no-local` | Do not listen for announcements on the local networks; only poll the `--target` addresses. Needs `--target` |
| `--interval SECONDS` | Pause between rounds, at least 1 (default 10) |
| `--timestamps` | Start each live `+`, `~` and `-` line with the date and time, in the same format as the log file. Not with `--list` |
| `--columns LIST` | The columns to show, comma-separated, in that order: any of `ip`, `name`, `model`, `type`, `mac`, `serial`, `firmware`, `ipmode`, `stream`, `playmode` (default: all but `type` and `ipmode`) |
| `--wrap` | Let lines wider than the window wrap, instead of cutting them at its edge |
| `--log [DIR]` | Also write a log file of every event and what discovery did, in `DIR` (default `logs/` next to `svsidiscover.py`). Without it, nothing is written |
| `--install` | Make `svsidiscover` a command you can run by name from any terminal (see [Running it from any terminal](#running-it-from-any-terminal)), then exit |
| `--uninstall` | Remove the command `--install` made, then exit |
| `--version` | Show the version and exit: the date of the last change to the script (from git, else the file's date), and its commit |
