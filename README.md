# svsidiscover: Discovery Tool for AMX SVSI by HARMAN

`svsidiscover.py` finds N-Series encoders and decoders from AMX SVSI by HARMAN on the network and keeps a live log of them: when each device is discovered, when its details change, and when it stops responding.

It listens for the discovery packets the devices announce (the same ones N-Able uses) and asks devices for their status with the N-Series Direct Control API command `getStatus`. It reads from devices but never changes anything on them.

![svsidiscover discovering N-Series encoders, decoders and an audio transceiver on another subnet with getStatus](screenshot.png)

## Getting started

The tool needs Python 3.9 or later and nothing else: it uses only the Python standard library, so there is nothing to install. Run it from the directory that contains `svsidiscover.py`:

```shell
python svsidiscover.py
```

On macOS and Linux, use `python3` if `python` is not found.

Press **Enter** at any time to list the devices currently responding, and **Ctrl+C** to quit. The path of the log file is shown on the last line when the tool exits. The screen shows events as they happen; the log file records every event with its date and time. To show the date and time on screen too, add `--timestamps`.

## Reading the output

```text
Discovering AMX SVSI by HARMAN devices...
  Local:     announcements to 239.254.12.16:50019 on 172.16.1.85 on en0 (172.16.1.0/24)
  Interval:  10s between rounds
Enter to list devices, Ctrl+C to quit

    #  IP Address      Name                            Model      Type     MAC Address       Serial Number      Firmware     IP Mode  Stream
+   1  172.16.1.81     N2622S-8B6DCA                   N2622S     Decoder  00:19:0B:8B:6D:CA N2622S15601302235  2.0.13       Static   134
+   2  172.16.1.80     N2612S-8B725A                   N2612S     Encoder  00:19:0B:8B:72:5A N2612S15601302819  2.0.13       Static   134
```

The header shows what is being discovered:

- **Local**: the network connections listened on for announcements.
- **Targets**: any addresses given with `--target` (see below).
- **Interval**: the pause between rounds of `getStatus` requests.

The columns come from the device's status:

| Column | From |
|---|---|
| Name | `NAME` (cut at 31 characters; N-Series names can be longer) |
| Model | The start of the serial number, for example `N2612S` from `N2612S15601302819` |
| Type | `Encoder` (`SVSI_TXGEN2`) or `Decoder` (`SVSI_RXGEN2`); other device types show their own type |
| MAC Address | `MAC` |
| Serial Number | The serial number after `SVSI_TXGEN2:` or `SVSI_RXGEN2:` |
| Firmware | `rel` (the release version) on units that report it, otherwise `SWVER` |
| IP Mode | `IPMODE`: `DHCP`, `Static` or `Auto IP` |
| Stream | `STREAM`: the stream an encoder sends, or the stream a decoder receives |

Each line starts with a mark:

| Mark | Meaning |
|---|---|
| `+` | Device discovered |
| `~` | Device reported new or changed details (name, model, type, MAC address, serial number, firmware, IP mode or stream), or its port 50002 was busy (see below) |
| `-` | Device disconnected: not seen for three rounds, and for a device that announces itself, three of its announcement intervals (about 32 seconds by default) |

Because Stream is watched, switching a decoder to another encoder shows as a `~` line.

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

### `getStatus` for other subnets and remote sites

Multicast does not usually pass through routers, so devices on other subnets need `--target`. Each round, the tool connects to every target on TCP port 50002, sends `getStatus`, and closes the connection as soon as the reply has arrived. Targets can be given as:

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

Unused addresses in a range take up to 2 seconds each to time out. Up to 64 are tried at a time, so a /24 takes about 8 seconds per round. For large ranges, lengthen the pause with `--interval` (in seconds, default 10). Devices are reported disconnected after three rounds without a reply, so a longer interval also means disconnected devices are reported later.

```shell
python svsidiscover.py --target 172.16.0.0/22 --interval 30
```

A device that both announces itself and is a target is not sent `getStatus`: its announcements are enough.

## Port 50002 and control systems

An N-Series device accepts one connection at a time on port 50002 and refuses others until that connection is closed. A control system (NetLinx, N-Command) that keeps a connection open therefore blocks `getStatus` from this tool. The tool keeps out of its way: it only uses `getStatus` for `--target` addresses and devices whose announcements lack their status, and holds each connection for well under a second. Even so, a control system that reconnects at that exact moment is refused once and has to retry, so on a live system prefer the announcements over `--target` where you can.

When a known device refuses the connection, its line is reported again with `~` and `port busy` in the last column:

```text
~   3  172.16.2.80     N2612S-8B725A                   N2612S     Encoder  00:19:0B:8B:72:5A N2612S15601302819  2.0.13       Static   134    port busy
```

A refusal does not count as a reply, so a target that keeps refusing is reported disconnected after three rounds. A device that also announces itself stays listed, because its announcements still arrive.

A new connection from the same IP address as the one holding the port takes the port over instead of being refused. Do not run this tool with `--target` on a computer that itself holds a control connection to the devices, such as one running control software: it would take over that connection.

## Troubleshooting

If a device does not appear, check that:

- the computer is on the same network as the device, or the device's subnet is given with `--target`;
- the network passes multicast to the computer: on networks with IGMP snooping, an IGMP querier must be active, as N-Series networks need anyway;
- Python is allowed through the firewall. Announcements arrive as incoming UDP on port 50019; allow the prompt from macOS or Windows Defender Firewall if one appears;
- for a target, nothing else holds its port 50002 (see above).

Each run writes a log under `logs/`, for example `logs/svsidiscover-20261215-113523.log`. It records every event, with the changes, and the network connections listened on.

## Differences from hcdiscover

N-Series devices have no HControl, so this tool leaves out what depends on it: there is no discovery request to broadcast (the devices announce themselves instead), no controller device lists or child devices, and so no `--no-children`, `--user` or `--password`.

## Options

| Option | Description |
|---|---|
| `--list` | Discover for two rounds, list the devices, then exit |
| `--target ADDRS` | Also ask these addresses, ranges or subnets for their status with `getStatus` on TCP 50002. Comma-separated and/or repeated |
| `--no-local` | Do not listen for announcements on the local networks; only poll the `--target` addresses. Needs `--target` |
| `--interval SECONDS` | Pause between rounds, at least 1 (default 10) |
| `--timestamps` | Start each live `+`, `~` and `-` line with the date and time, in the same format as the log file. Not with `--list` |
