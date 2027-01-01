[简体中文](README.md) | **English**

> [!WARNING]
> This project is a technical proof of concept, intended for study and research only. Do not use it for any activity that violates the laws or regulations of the country or region where you live. You are solely responsible for how you use it.
>
> 本项目仅为技术概念验证，仅供学习和研究。请勿将其用于任何违反您所在国家或地区法律法规的行为，使用者须自行承担由此产生的一切责任。

# wsguard

WireGuard over standard HTTPS connections, which can pass through CDNs and reverse proxies such as nginx. It runs on Linux and Windows, with a graphical interface on Windows.

Keys, encryption and handshakes are exactly those of the official WireGuard, as wsguard uses the official wireguard-go. It only replaces the transport, and adds the tools to install it, configure it, and route all traffic through it.

- [Differences from the official WireGuard](#differences-from-the-official-wireguard)
- [Installation](#installation)
- [Ways to connect](#ways-to-connect)
- [Configuration](#configuration)
- [Tuning the connection](#tuning-the-connection): several entrances, redundant sending, several connections, path selection, adding up bandwidth
- [Full tunnel](#full-tunnel)
- [Reverse proxies and CDNs](#reverse-proxies-and-cdns)
- [Performance](#performance)
- [Development](#development)

## Differences from the official WireGuard

| | Official WireGuard | wsguard |
|---|---|---|
| Transport | UDP only | HTTP/3 WebTransport (UDP), or WebSocket over HTTP/2 or HTTP/1.1 (TCP) |
| nginx as an HTTP proxy, CDNs | Cannot pass | WebSocket can |
| When UDP is blocked | Cannot connect | Uses TCP, and returns to UDP when that works again |
| Server addresses | One per peer | Several, all connected; uses the fastest and switches when it fails |
| Lost packets and failing paths | Left to the programs inside the tunnel | Can send games and calls over several entrances at once; the first copy counts |
| Paths through the network | Whichever it happens to get | Can regularly try several and move to the fastest |
| Several networks | One at a time | Linux clients can add up their bandwidth with MPTCP |
| When the server's IP changes | Names are resolved once, at the start | Names are resolved again on every reconnect |
| Queueing in the tunnel | Up to the system | Built-in fair queueing, so downloads do not slow down games and websites |
| Access control | Keys | Keys and a token; requests without the token only get a 404 |
| NAT on the server | Write your own firewall rules | `NAT = yes`, on Windows too |

The price:

- Both ends must run wsguard. Official clients cannot connect, and there is no version for phones or macOS.
- It runs in user space, and needs more CPU time than WireGuard in the Linux kernel.
- WebSocket uses TCP. When the path loses packets, delays are clearly higher than with UDP.

## Installation

Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.sh | sudo sh
```

Windows, in PowerShell as administrator (save the script to a file first; piping it to `iex` does not work):

```powershell
irm https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

The script downloads the source, compiles and installs it, asks questions to create a configuration, and can register a system service that starts at boot. Its messages are in Chinese. Install the server first: it creates a `clientN.conf` for every client, which you import when you install the client.

Afterwards, `wsguard-manage` opens a menu. It also takes a command directly. On Windows it is `wsguard-manage.cmd` in the installation directory.

| Command | Effect |
|---|---|
| `update` | Update to the latest version and restart the service; goes back to the old version if the new one does not start |
| `config` | Change the configuration, such as port, token, certificate and clients; client files in the same directory are updated too |
| `service` | Register the service to start at boot, or change the configuration that it uses |
| `start` `stop` `restart` `status` | Control the service, show its state and log |
| `uninstall` | Remove the service and the program, and ask whether to delete configurations and keys |

Keep both ends up to date. Different versions work together, but what the older end does not support has no effect, or less.

<details>
<summary>Options and details of the scripts</summary>

| install.sh | install.ps1 | Option |
|---|---|---|
| `--dir DIR` | `-Dir DIR` | Where to install; `/usr/local/bin` or `Program Files\wsguard` by default |
| `--config-dir DIR` | `-ConfigDir DIR` | Where to keep configurations; `/etc/wsguard` or `ProgramData\wsguard` by default |
| `--ref REF` | `-Ref REF` | Branch, tag or commit to compile; `main` by default |
| `--force` | `-Force` | Compile even if this is the latest version |
| `--no-config` | `-NoConfig` | Only install the program |
| `--purge` | `-Purge` | Also delete configurations and keys when uninstalling |
| `-y` | `-Yes` | Ask nothing and use the defaults |

- When piping the script, put options after `sudo sh -s --`.
- Ordinary users can install to a directory of their own, but cannot register a service.
- It supports systemd, OpenRC, procd on OpenWrt, SysV init and Windows services. A service that exits unexpectedly restarts after 5 seconds.
- Go need not be installed. Without version 1.21 or later, the script downloads an official one for the moment and verifies its checksum. Compiling takes about 1.5 GB of free space; source, compiler and caches are deleted afterwards.
- If proxy.golang.org cannot be reached, it uses goproxy.cn. `GOPROXY` and `HTTPS_PROXY` are respected.
- On Windows it also downloads wintun.dll and verifies its checksum. Uninstalling leaves the wintun driver, as other programs may use it.
- It does not change the firewall, but lists the ports to open at the end.

</details>

### Graphical interface on Windows

After installing as administrator, open `wsguard` in the start menu. It works much like the official WireGuard client: import, create, edit and delete tunnels, activate and deactivate them, and see the latest handshake, traffic and log. Its texts are in Chinese.

- It is only the interface. Tunnels run in a system service, so closing the interface does not affect them, and you can use `wsguard-manage` as well.
- An active tunnel starts at boot. Only one can be active; activating another one switches to it.
- The log is trimmed by itself, to about the newest 1000 lines.

### Compiling and running by hand

This needs Go 1.27.5, which versions from 1.21 on download by themselves. Running needs administrator or root rights, and on Windows [wintun.dll](https://www.wintun.net/) next to the program.

```sh
go build ./cmd/wsguard
wsguard init -dir conf              # ask questions and create configurations for server and clients
wsguard config conf/server.conf     # ask questions to change one, for example to add a client
wsguard gencert vpn.example.com     # create a self-signed certificate if you have no other
wsguard up conf/server.conf
```

Compile the graphical interface with `go build -ldflags "-H windowsgui -s -w" ./cmd/wsguard-gui`, and put it in one directory with `wsguard.exe` and `wintun.dll`.

## Ways to connect

| Client endpoint | Protocol | Suitable for |
|---|---|---|
| `https://` | Automatic: tries HTTP/3 first, uses WebSocket if that fails, and tries HTTP/3 again every 2 minutes | Direct connections where UDP may or may not work |
| `h3://` | HTTP/3 WebTransport datagrams (UDP) | Direct connections where UDP works; lowest delay when packets are lost |
| `h2://` | WebSocket over HTTP/2, or over HTTP/1.1 if that is not supported (TCP) | Networks where only TCP works |
| `wss://` | WebSocket over HTTP/1.1 (TCP) | nginx and CDNs |

When wsguard reconnects or changes the protocol, connections inside the tunnel stay up, and no new handshake is needed.

By default the server offers TCP and UDP on the same port. `Protocols = h2` or `Protocols = h3` limits it to one. Open the matching port in the firewall: h2 and wss use TCP, h3 uses UDP.

## Configuration

The format is that of wg-quick. See [server.conf](examples/server.conf) and [client.conf](examples/client.conf) for complete examples.

- Supported standard keys: `PrivateKey`, `Address`, `MTU`, `DNS`, `PublicKey`, `PresharedKey`, `AllowedIPs`, `Endpoint`, `PersistentKeepalive`.
- Other wg-quick keys, such as `ListenPort`, `PostUp` and `Table`, are errors. Routes for `AllowedIPs` are added automatically.

wsguard adds these keys, all in `[Interface]`:

| Server | Effect |
|---|---|
| `Listen = :443` | Accept HTTPS connections directly; needs `Cert` and `Key` |
| `Protocols = h2` | Offer only h2 or h3; both by default |
| `ProxyListen = 127.0.0.1:8080` | Accept cleartext HTTP from a reverse proxy; can be combined with `Listen` |
| `Path = /tunnel` | URL path of the tunnel; `/` by default |
| `Token = …` | A password that clients must present |
| `NAT = yes` | Let clients reach the internet through the server |

| Client | Effect |
|---|---|
| `Token = …` | Same as on the server |
| `CertSHA256 = …` | For a server with a self-signed certificate; printed by `wsguard gencert`. Can be combined with a CDN, see [Several entrances](#several-entrances) |
| `SkipCertCheck = yes` | Accept any certificate, even if it is self-signed, expired or for another name; meant for testing a CDN. Off by default. `CertSHA256` has no effect with it. WireGuard still encrypts what is in the tunnel, but someone in between can read the Token, so remove this after the test |
| `Redundant` `Connections` `TryPaths` `MPTCP` | See [Tuning the connection](#tuning-the-connection) |
| `DirectUDPPorts = 53, 27000-27100` | See [Full tunnel](#full-tunnel) |

**MTU** is 1360 by default, and should be the same on both ends.

- Do not go below 1328, or some games lose many packets. Steam's network library, for example, sends UDP packets of up to 1328 bytes, and may forbid fragmenting them.
- With only h2 and wss, 1500 is fine, and makes downloads from a server with one CPU core about 5% faster, as there are fewer packets. With h3, a higher value is not advisable: packets that do not fit in one datagram are sent in two parts, and so get lost more often. On paths with an MTU below 1500, that also happens with the default. Packets above 2500 cannot be sent.

### Sending over WebSocket

Set `PerformanceProfile` in the sender's `[Interface]` section, for example on the server for downloads. The other end needs no change. This works over HTTP/1.1 and HTTP/2 on Linux and Windows. HTTP/3 is unchanged.

```ini
[Interface]
PerformanceProfile = efficient
```

| Profile | When to try it | What changes |
|---|---|---|
| `standard` (default) | Start here for ordinary traffic | Usual batching and fair queueing |
| `efficient` | The sender is short of CPU | With batching, the HTTP/1.1 server fits a normal frame in one write without a second buffer copy. |
| `smooth` | Short connections wait behind downloads | Also ends a batch of backlogged traffic at half the usual byte target. More writes can cost CPU and peak throughput. |

With `smooth`, an optional `BulkMbps = 80` sets a pacing target **per WebSocket** in the sending direction (integer Mbit/s, 0–1000000, default 0 for no target).

- Each connection has its own clock. Four busy connections can use four times that rate. Existing socket limits still apply.
- Handshakes, keepalives and each flow's first turn in the fair queue go ahead. Later turns count bytes including WireGuard overhead. Traffic that keeps draining its queue can exceed the target. Setting it too low can increase queueing and drops for bulk flows.

Compare delay under load as well as throughput. Remove both keys to restore the default.

## Tuning the connection

All of these are off by default, and set on the client:

| Goal | Setting | Requires |
|---|---|---|
| Always use the fastest entrance, and switch when it fails | Several addresses in `Endpoint` | A server with several entrances |
| Connect by a certain IP address or another name | `address@URL` in `Endpoint` | Nothing |
| Keep games and calls free of lost packets and failing entrances | `Redundant = yes` | Several entrances |
| Faster parallel downloads when packets are lost | `Connections = 4` | An `h2://` or `wss://` endpoint |
| Avoid paths that are congested or take a detour | `TryPaths = 9` | An `h2://` or `wss://` endpoint |
| Add up the bandwidth of several internet connections | `MPTCP = yes` | A Linux client, over TCP |

They can be combined.

Two more things work by themselves:

- **Fair queueing** (FQ-CoDel): connections inside the tunnel take turns, and those that are new or send little go first. So a download only delays itself.
- **BBR**: if the default congestion control on Linux is cubic or reno, wsguard uses BBR for its own TCP connections, if the kernel has it. The system's settings stay as they are. When a proxy such as nginx makes the outside connection, enable BBR in the system yourself.

### Several entrances

If one server can be reached at several addresses, for example directly and through some CDN domains, list all of them, separated by commas. The protocols can differ:

```ini
Endpoint = wss://a.example.com/tunnel, wss://b.example.com/tunnel, h3://c.example.com/tunnel
```

The client connects to all entrances, uses the one with the lowest delay, and keeps the others ready.

- The delay is the whole round trip to the server. It is compared every 2 minutes, and another entrance must be faster by 10 % and by 2 ms. Nothing is compared while the tunnel carries more than about 2 Mbit/s.
- When the entrance in use disconnects, the client switches at once. When it stays connected but stops answering, that takes about 4 seconds. Connections inside the tunnel stay up.
- All addresses must lead to the same wsguard process, and share `Token`.
- A direct entrance with a self-signed certificate can be combined with a CDN. A certificate that matches `CertSHA256` is accepted, whatever name it is for. Any other is refused if the URL has an IP address. If it has a name, a regular certificate for that name is accepted too.

### A certain address, or another name

Before the URL and an `@`, you can put the IP address to connect to, or another name. There is no need to change the hosts file of the system:

```ini
Endpoint = h3://203.0.113.5/tunnel, 192.0.2.1@wss://cdn.example.com/tunnel, fast.example.net@wss://cdn.example.com/tunnel
```

- This only decides where the connection goes. The SNI, the Host header, the name in the certificate and the port are still those of the URL.
- IPv6 addresses have no brackets here, as in `2001:db8::1@wss://cdn.example.com/tunnel`.
- It applies to one entrance. So the same URL can be listed several times, with different addresses.
- When this fails, the client does not try the addresses of the URL's own name. To have those as a fallback, add an entrance without an address.
- `TryPaths` only uses the given address, or all addresses of the given name.
- A CDN may not accept your domain on each of its addresses. Cloudflare, for example, answers with 403 then (error 1034).

### Redundant sending: Redundant

Each packet of a connection that sends little goes over all entrances. The first copy counts, and WireGuard drops the others as repeated. While one entrance works, lost packets and interruptions go unnoticed. Results on two emulated entrances:

| | Off | On |
|---|---|---|
| The entrance in use stops answering: interruption for a game | 3.2 s | none |
| The same during a download at full speed | 4.0 s | 0.4 s |
| 1 % packet loss: 99.9 % of answers arrive within | 135 ms | 76 ms |

- A connection that sends more than 4 Mbit/s uses only the fastest entrance, so downloads do not take twice the bandwidth. The extra traffic is at most 10 Mbit/s in each direction.
- It reduces spikes, not the average delay. It works best when the entrances are about equally fast.
- It does not help with trouble on a part that all entrances share, such as the line from your home to the provider. If a download fills a shared line, delays even rise slightly.

### Several connections: Connections

How many WebSocket connections to use at once for each entrance, 8 at most. Each connection inside the tunnel stays on one of them, so a lost packet only holds up what travels on the same one. A single download does not get faster, and when parallel downloads fill the line, delays have higher spikes.

### Path selection: TryPaths

There are often several paths between two points of a provider's network (ECMP). Each new connection gets one of them depending on its source port, among other things, and they can differ a lot in quality. With this option, the client opens 9 to 32 more connections every 2 minutes, compares them with the current one for about 4 seconds, moves to the fastest, and closes the others.

- The number is the total for each round. Several entrances or connections take turns, and do not multiply it.
- If the server's name has several IP addresses, as is common with CDNs, the connections are spread over all of them, IPv4 and IPv6. So this also avoids an address that is reached by a detour. After a disconnect, the client first returns to the address it had chosen.
- A higher number is more likely to find a good path. If one of 8 paths is good, 9 tries find it with a probability of about 70 %, and 32 tries with about 99 %.
- It measures the whole round trip to the server, through the CDN or proxy. The conditions for moving are the same as with several entrances, and moving interrupts nothing.
- `keeping the path: 45ms, others [46ms 45ms 90ms …]` in the log is the result of the first comparison. If the paths are always about the same, you do not need this option.

### Adding up bandwidth: MPTCP

The Linux kernel spreads the data of one TCP connection over several networks. Even a single download gets faster, and the connection survives when one network fails. This works with `wss://` and `h2://`, but not with h3, which uses UDP. **How much bandwidth it really adds has not been tested yet**, only that it uses plain TCP where MPTCP is not supported.

- **The server** needs no settings on Linux, and one public IP address is enough.
- **A proxy in between** must support MPTCP too, and have it enabled: `listen 443 ssl multipath;` in nginx 1.29.7 or later, `bind mptcp@:443` in HAProxy 3.1 or later. There is no evidence that Cloudflare supports it.
- **The kernel** must be 5.6 or later. On both ends 6.9 or later is better: with older ones, delays are higher when the line is full.
- **Each network** needs a default route of its own, and reverse path filtering must not be strict (`sysctl net.ipv4.conf.eth1.rp_filter=2`).

The client must tell the kernel the addresses of its other networks. NetworkManager 1.40 or later does this by itself. Otherwise, run this for each additional network, but not for the tunnel's own address:

```sh
ip mptcp endpoint add 192.168.2.10 dev eth1 subflow
```

`using Multipath TCP` in the log means that it is in use, and `ss -tani | grep mptcp` shows its subflows. If the networks differ a lot in delay, the delay rises, so `Redundant` is the better choice for games.

## Full tunnel

Choose “全部流量” (all traffic) when creating the server's configuration. To change an existing one:

```ini
# Server, [Interface]
NAT = yes

# Client, [Interface]
DNS = 1.1.1.1, 8.8.8.8
# Client, [Peer]
AllowedIPs = 0.0.0.0/0, ::/0
```

- **The way to the server stays outside the tunnel by itself.** That applies to wsguard's own connections, not to the server's IP address. So it does not matter if a CDN changes addresses, and other websites on the same address still go through the tunnel.
- **Nothing goes around the tunnel while it is disconnected.** When the program exits normally, the routes are restored.
- **The local network and incoming connections keep working.** SSH, websites and ports published by Docker still answer through the interface where the connection came in.
- **UDP services can be an exception.** Some answer without giving a source address, and the answer is sent into the tunnel. On Linux clients, list their ports in `DirectUDPPorts`; everything sent from these ports stays outside the tunnel. Windows does not support this.
- **IPv6**: if the server has a public IPv6 address, add an IPv6 network to the tunnel with `wsguard-manage config` to reach IPv6 websites. Otherwise keep `::/0` anyway, so that IPv6 traffic does not go around the tunnel.
- **DNS**: Linux needs systemd-resolved or resolvconf. Windows may also ask the DNS servers of other interfaces, so DNS leaks cannot be ruled out there.

<details>
<summary>System requirements and how it works</summary>

- **Linux clients** use an fwmark and policy routing, and need the full iproute2, as the `ip` of BusyBox is not enough. Keeping the way back for forwarded ports takes iptables or nft. Your own `ip rule` entries with a priority number above 29540 come after those of the tunnel.
- **Windows clients** bind wsguard's connections to the physical interface that reaches the server.
- **NAT on a Linux server** uses iptables and ip6tables, or nft without them. It enables IP forwarding in the system. On exit it removes its rules, but leaves forwarding enabled. When it enables IPv6 forwarding, it sets `accept_ra=2` on interfaces that get their route from router advertisements, as the server would lose its IPv6 default route otherwise.
- **NAT on a Windows server** happens inside the program. It supports TCP, UDP and ping, changes no system settings, and does not conflict with Hyper-V or Docker, but needs more CPU time than the system's NAT. The Windows firewall still applies when clients connect to the server's own addresses.

</details>

## Reverse proxies and CDNs

| Front end | WebSocket (h2, wss) | HTTP/3 (h3) |
|---|---|---|
| nginx | Works, over HTTP/1.1 | Not as an HTTP proxy; forward UDP with `stream`, or let UDP 443 reach wsguard directly |
| HAProxy | Works, over HTTP/2 | Not supported |
| Cloudflare and other CDNs | Works; best with `wss://` | Not supported; `https://` uses WebSocket instead |

See [nginx.conf](examples/nginx.conf) for nginx. The recommended setup gives TCP 443 to nginx and leaves UDP 443 to wsguard:

```ini
ProxyListen = 127.0.0.1:8080
Listen = :443
Protocols = h3
```

- `ProxyListen` trusts `X-Forwarded-For`, so only the reverse proxy may be able to reach it.
- With a CDN, let it connect to nginx or to `Listen`. Behind a CDN, configure the `realip` module in nginx, or the rate limit for handshakes sees the addresses of the CDN.
- Make sure that the CDN's terms of service allow this kind of traffic.

## Performance

All of this was measured with the current version, and shows medians. TCP is emulated both inside and outside the tunnel, so the numbers are only good for comparison, and do not tell the speed of a real path.

**Effect of packet loss**: a path with 50 Mbit/s and a round trip of 40 ms, with one download in the tunnel. The delay is that of another connection that sends little meanwhile, one way, as p50 / p99. The path itself takes 20 ms.

| Random loss | Throughput (Mbit/s): plain UDP | h3 | wss | Delay (ms): plain UDP | h3 | wss |
|---|---|---|---|---|---|---|
| 0% | 44.9 | 43.7 | 43.7 | 47 / 60 | 47 / 68 | 46 / 194 |
| 0.1% | 13.3 | 11.1 | 11.1 | 20 / 52 | 21 / 81 | 66 / 210 |
| 1% | 2.9 | 2.7 | 2.9 | 20 / 23 | 21 / 135 | 162 / 412 |
| 3% | 1.4 | 1.2 | 1.2 | 20 / 21 | 23 / 173 | 246 / 707 |

- Throughput differs little, but when packets are lost, h3 has far lower delays than wss. h2 is close to wss. The p99 of wss varies a lot between runs.
- This emulates Linux, which can leave unsent data in wsguard's queues (`TCP_NOTSENT_LOWAT`) and so keeps the delay low under load. Windows cannot do that. Nor can wsguard control the buffers of a CDN or nginx in between.

**Effect of several connections**: a path with 500 Mbit/s and a round trip of 40 ms, with 8 downloads in the tunnel, over wss.

| Random loss | Throughput (Mbit/s): 1 connection | 4 | 8 | Delay (ms): 1 connection | 4 | 8 |
|---|---|---|---|---|---|---|
| 0% | 446 | 444 | 443 | 38 / 40 | 50 / 179 | 55 / 113 |
| 0.01% | 61 | 250 | 323 | 35 / 219 | 27 / 112 | 23 / 102 |

**Limits set by the CPU**: without a real network, both ends on one Windows 11 computer (Ryzen 9 7845HX), with WireGuard's encryption, and a tunnel MTU of 1280.

| | Plain UDP | h3 | h2 | wss |
|---|---|---|---|---|
| 1 client (Mbit/s) | 699 | 342 | 2695 | 3397 |
| 16 clients (Mbit/s) | 3503 | 1781 | 5360 | 5724 |
| 1 client, 64-byte packets (thousands per second) | 70 | 198 | 968 | 1032 |
| CPU cores used with 1 client, both ends together | 2.7 | 5.0 | 5.6 | 3.7 |
| Round trip of the transport, median (µs) | 57 | 137 | 103 | 77 |

- WebSocket writes several queued packets at once, which makes it much faster than UDP on Windows, where each packet is sent by itself. When nothing is queued, a packet leaves at once, and never waits for others.
- Runs differ by a factor of about 1.5. In this test, h3 occasionally reaches only about 7 Mbit/s, for an unknown reason.

**WebSocket sender**

One CPU under WSL2 (Ryzen 9 7845HX). Median of five runs, 11 queued packets of 1392 bytes each. This measures the HTTP/1.1 server up to an in-memory writer, without TLS or network delay.

| Profile | ns per 11 packets | Bytes allocated | Writes |
|---|---:|---:|---:|
| `standard` | 2129 | 0 | 1 |
| `efficient` | 1839 | 0 | 1 |
| `smooth` | 2120 | 0 | 2 |

To compare delay under load, run the second command with each profile. Add `-bulk-mbps 32` to try pacing with `smooth`.

```sh
go test ./httpbind -run '^$' -bench '^BenchmarkH1Batch$' -benchmem -cpu 1 -benchtime 500ms -count 5
go run ./cmd/bench -via wss -performance smooth -pool 2 -streams 12 -mbps 90 -rtt 60ms -loss 0 -conns 10 -parallel 1 -t 4s
```

<details>
<summary>Repeating these measurements</summary>

```sh
go run ./cmd/bench -via udp,h3,h2,wss -loss 0,0.1,1,3 -seeds 5
go run ./cmd/bench -mbps 500 -streams 8 -pool 4 -via wss -loss 0,0.01 -seeds 4 -parallel 1 -mtu 1360 -t 6s
go run ./cmd/bench -loopback -seeds 5 -t 500ms
```

The first one uses a tunnel MTU of 1280. The emulated path does not allow path MTU discovery, so with 1360, h3 would send every full packet in two parts and look worse than it is. On real UDP sockets, that only happens within the first second of a connection.

</details>

## Development

| Directory | Content |
|---|---|
| `httpbind/` | The transport, an implementation of wireguard-go's `conn.Bind` that other programs can embed; the server is an `http.Handler` |
| `cmd/wsguard/` | The command line program |
| `cmd/wsguard-gui/` | The graphical interface for Windows, without any tunnel or transport code |
| `cmd/bench/` | Benchmarks; they run in one process and need no privileges |
| `internal/usernat/` | NAT in user space for Windows servers, based on gVisor |
| `internal/netem/` | Emulated links with limited rate, delay and loss, based on gVisor |
| `internal/netstack/` | Creates TCP/IP stacks within the process, for the two packages above and the tests |
| `internal/config/` | Reads configuration files and keys |

- Tests: `go test ./...`. Always run them after updating Go or a dependency, as two parts depend on how the standard library works inside. Go's HTTP/2 server has extended CONNECT disabled by default, and `httpbind/internal/xconnect` enables it for the whole process. The standard client cannot send such requests, so the h2 client is our own (`httpbind/h2client.go`).
- Standards: WebSocket as in RFC 6455 and RFC 8441, and WebTransport datagrams over HTTP/3, without WebTransport streams.
- Tested with nginx 1.26.3, HAProxy 3.0.11, the `WebTransport` API of Chromium 156, and the HTTP/2 client of Node 24.

## License

MIT, see [LICENSE](LICENSE).
