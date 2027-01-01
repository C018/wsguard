**简体中文** | [English](README-en.md)

> [!WARNING]
> 本项目仅为技术概念验证，仅供学习和研究。请勿将其用于任何违反您所在国家或地区法律法规的行为，使用者须自行承担由此产生的一切责任。
>
> This project is a technical proof of concept, intended for study and research only. Do not use it for any activity that violates the laws or regulations of the country or region where you live. You are solely responsible for how you use it.

# wsguard

让 WireGuard 走标准的 HTTPS 连接，可以经过 nginx 等反向代理和 CDN。支持 Linux 和 Windows，Windows 有图形界面。

密钥、加密和握手与官方 WireGuard 完全相同，直接使用官方的 wireguard-go。wsguard 只替换了传输层，并补上了安装、配置和全局代理所需的工具。

- [与官方 WireGuard 的区别](#与官方-wireguard-的区别)
- [安装](#安装)
- [连接方式](#连接方式)
- [配置](#配置)
- [连接优化](#连接优化)：多入口、冗余发送、多连接、线路优选、带宽叠加
- [全局代理](#全局代理)
- [反向代理与 CDN](#反向代理与-cdn)
- [性能](#性能)
- [开发](#开发)

## 与官方 WireGuard 的区别

| | 官方 WireGuard | wsguard |
|---|---|---|
| 传输 | 只有 UDP | HTTP/3 WebTransport（UDP），或 HTTP/2、HTTP/1.1 WebSocket（TCP） |
| nginx 七层代理、CDN | 不能经过 | WebSocket 可以 |
| UDP 不通时 | 无法连接 | 自动改用 TCP，UDP 恢复后再切回去 |
| 服务端地址 | 每个对端一个 | 可以填多个，同时连接，用最快的，失效时自动切换 |
| 丢包和线路故障 | 由上层程序自己重传 | 可以让游戏、语音同时走多个入口，先到的有效 |
| 运营商线路 | 走到哪条算哪条 | 可以定期试多条线路，换到最快的 |
| 多个网络 | 同一时间只用一个 | Linux 客户端可以用 MPTCP 叠加带宽 |
| 服务端更换 IP | 域名只在启动时解析一次 | 每次重连都重新解析 |
| 隧道内排队 | 由系统决定 | 内置公平排队，下载时游戏和网页不受拖累 |
| 接入验证 | 密钥 | 密钥之外还有 Token，没有 Token 的请求只会得到 404 |
| 服务端 NAT | 自己写防火墙规则 | `NAT = yes`，Windows 也支持 |

代价：

- 两端都要运行 wsguard，官方客户端连不上。没有手机和 macOS 版本。
- 它在用户态运行，CPU 占用高于 Linux 内核里的 WireGuard。
- WebSocket 基于 TCP。线路丢包时，延迟会明显高于 UDP。

## 安装

Linux：

```sh
curl -fsSL https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.sh | sudo sh
```

Windows，在管理员 PowerShell 中运行（要先存成文件，不能直接管道给 `iex`）：

```powershell
irm https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

脚本会下载源码并编译、安装，再通过问答生成配置，并可注册为开机启动的系统服务。先装服务端，它会为每个客户端生成一个 `clientN.conf`；装客户端时选择这个文件导入即可。

安装后运行 `wsguard-manage` 打开管理菜单，也可以直接带命令（Windows 上是安装目录中的 `wsguard-manage.cmd`）：

| 命令 | 作用 |
|---|---|
| `update` | 更新到最新版本并重启服务；新版本无法启动时自动恢复旧版本 |
| `config` | 修改配置，例如端口、Token、证书、增删客户端；同一目录中的客户端配置会同步修改 |
| `service` | 注册系统服务并开机启动，或更换它使用的配置 |
| `start` `stop` `restart` `status` | 控制服务，查看状态和日志 |
| `uninstall` | 停止并删除服务和程序，并询问是否删除配置和密钥 |

建议两端都保持最新版本。新旧版本可以互通，但旧的一端不支持的功能不会生效，或效果变差。

<details>
<summary>脚本选项和细节</summary>

| install.sh | install.ps1 | 选项 |
|---|---|---|
| `--dir 目录` | `-Dir 目录` | 安装目录，默认 `/usr/local/bin` 或 `Program Files\wsguard` |
| `--config-dir 目录` | `-ConfigDir 目录` | 配置目录，默认 `/etc/wsguard` 或 `ProgramData\wsguard` |
| `--ref 版本` | `-Ref 版本` | 要编译的分支、标签或提交，默认 `main` |
| `--force` | `-Force` | 已是最新版时也重新编译 |
| `--no-config` | `-NoConfig` | 只安装程序 |
| `--purge` | `-Purge` | 卸载时一并删除配置和密钥 |
| `-y` | `-Yes` | 不提问，全部用默认值 |

- 通过管道运行时，选项写在 `sudo sh -s --` 后面。
- 普通用户也能安装到自己的目录，但不能注册服务。
- 支持 systemd、OpenRC、OpenWrt 的 procd、SysV init 和 Windows 服务。意外退出后 5 秒自动重启。
- 不需要预先安装 Go：没有 1.21 以上的版本时，会临时下载官方版本并核对校验值。编译需要约 1.5 GB 空闲空间，源码、编译器和缓存用完即删。
- 连不上 proxy.golang.org 时改用 goproxy.cn；已设置的 `GOPROXY` 和 `HTTPS_PROXY` 照常生效。
- Windows 上会一并下载 wintun.dll 并核对校验值。卸载时保留 wintun 驱动，因为其他程序可能也在用。
- 脚本不修改防火墙，配置结束时会列出需要放行的端口。

</details>

### Windows 图形界面

以管理员身份安装后，在开始菜单中打开 `wsguard`。用法和 WireGuard 官方客户端相近：导入、新建、编辑和删除隧道，激活和停用，查看最近握手、流量和日志。

- 它只是界面，隧道由系统服务运行，所以退出界面不影响隧道，也可以和 `wsguard-manage` 混用。
- 激活的隧道会开机自动启动。同一时间只能激活一条，激活另一条时会自动切换。
- 日志自动清理，只保留最新的 1000 条左右。

### 手动编译和运行

需要 Go 1.27.5；1.21 以上的版本会自动下载它。运行时需要管理员或 root 权限，Windows 还要把 [wintun.dll](https://www.wintun.net/) 放在程序旁边。

```sh
go build ./cmd/wsguard
wsguard init -dir conf              # 通过问答生成服务端和客户端的配置
wsguard config conf/server.conf     # 通过问答修改，例如添加客户端
wsguard gencert vpn.example.com     # 没有正式证书时，生成自签名证书
wsguard up conf/server.conf
```

图形界面用 `go build -ldflags "-H windowsgui -s -w" ./cmd/wsguard-gui` 编译，和 `wsguard.exe`、`wintun.dll` 放在同一目录。

## 连接方式

| 客户端端点 | 使用的协议 | 适合 |
|---|---|---|
| `https://` | 自动选择：先试 HTTP/3，不通就用 WebSocket，之后每 2 分钟再试 HTTP/3 | 直连，不确定 UDP 能不能用 |
| `h3://` | HTTP/3 WebTransport 数据报（UDP） | 直连且 UDP 可用，丢包时延迟最低 |
| `h2://` | HTTP/2 WebSocket，不支持时用 HTTP/1.1（TCP） | 只有 TCP 可用 |
| `wss://` | HTTP/1.1 WebSocket（TCP） | 经过 nginx 或 CDN |

重连和切换协议时，隧道内的连接不会断，也不需要重新握手。

服务端默认在同一端口上同时开放 TCP 和 UDP。用 `Protocols = h2` 或 `Protocols = h3` 可以只开放一种。防火墙要放行对应的端口：h2 和 wss 是 TCP，h3 是 UDP。

## 配置

格式与 wg-quick 相同，完整例子见 [server.conf](examples/server.conf) 和 [client.conf](examples/client.conf)。

- 支持的标准键：`PrivateKey`、`Address`、`MTU`、`DNS`、`PublicKey`、`PresharedKey`、`AllowedIPs`、`Endpoint`、`PersistentKeepalive`。
- 其他 wg-quick 键（例如 `ListenPort`、`PostUp`、`Table`）会报错。`AllowedIPs` 的路由会自动添加。

下面是 wsguard 新增的键，都写在 `[Interface]` 中：

| 服务端 | 作用 |
|---|---|
| `Listen = :443` | 直接接受 HTTPS 连接，需要 `Cert` 和 `Key` |
| `Protocols = h2` | 只开放 h2 或 h3，默认两种都开放 |
| `ProxyListen = 127.0.0.1:8080` | 接受反向代理转发来的明文 HTTP，可以和 `Listen` 同时使用 |
| `Path = /tunnel` | 隧道的 URL 路径，默认 `/` |
| `Token = …` | 客户端必须提供的口令 |
| `NAT = yes` | 让客户端通过服务端上网 |

| 客户端 | 作用 |
|---|---|
| `Token = …` | 与服务端相同 |
| `CertSHA256 = …` | 服务端用自签名证书时填写，由 `wsguard gencert` 给出。可以和 CDN 混用，见[多个入口](#多个入口) |
| `SkipCertCheck = yes` | 接受任何证书，包括自签名、过期和域名不符的，用于测试 CDN。默认不启用，启用后 `CertSHA256` 不起作用。隧道内容仍由 WireGuard 加密，但中间人可以看到 Token，所以测试完应当去掉 |
| `Redundant` `Connections` `TryPaths` `MPTCP` | 见[连接优化](#连接优化) |
| `DirectUDPPorts = 53, 27000-27100` | 见[全局代理](#全局代理) |

**MTU** 默认 1360，两端应当一致。

- 不要低于 1328，否则部分游戏会严重丢包。例如 Steam 的网络库会发送最大 1328 字节的 UDP 包，并且可能禁止分片。
- 只用 h2 和 wss 时可以设为 1500，包更少，单核服务端的下行约快 5%。用 h3 时不建议调高：一个数据报装不下的包会拆成两份，丢包率随之变高。路径 MTU 低于 1500 时，默认值也会这样。超过 2500 的包无法发送。

### WebSocket 发送方式

在发送端的 `[Interface]` 中设置 `PerformanceProfile`，例如下载时改服务端。对端无需改动。Linux 和 Windows 上的 HTTP/1.1、HTTP/2 都适用，HTTP/3 不受影响。

```ini
[Interface]
PerformanceProfile = efficient
```

| 模式 | 适用场景 | 发送方式 |
|---|---|---|
| `standard`（默认） | 日常使用 | 保持原有的批量发送和公平排队 |
| `efficient` | 发送端 CPU 紧张 | 协商了批量发送时，HTTP/1.1 服务端通常一次就能写出整帧，少复制一次 |
| `smooth` | 下载时短连接等待太久 | 在前者基础上，有积压的流按原来一半的目标字节数分批。写入次数增加，可能多用 CPU、降低峰值吞吐 |

使用 `smooth` 时还可设置 `BulkMbps = 80`。这是**每条 WebSocket** 的发送目标速率，单位 Mbit/s，取 0 到 1000000 的整数，默认 0 不设目标。

- 每条连接独立计时，4 条忙碌的连接合计可达 4 倍。系统原有限速仍然生效。
- 握手、保活和每条流在公平队列中的第一轮都不用等。后续轮次按包含 WireGuard 开销的字节数计时。队列经常清空的流量可能超过目标。目标过低时，大流排队更久，丢包可能增加。

选择时同时比较满载延迟和吞吐。删除这两项即可恢复默认。

## 连接优化

以下功能默认都不启用，都在客户端设置：

| 想要的效果 | 设置 | 前提 |
|---|---|---|
| 总是用最快的入口，失效时自动切换 | `Endpoint` 填多个地址 | 服务端有多个入口 |
| 经过指定的 IP 或优选域名连接 | 在 `Endpoint` 中写成 `IP@网址` | 无 |
| 游戏、语音不受丢包和入口故障影响 | `Redundant = yes` | 有多个入口 |
| 线路丢包时，多线程下载更快 | `Connections = 4` | 端点是 `h2://` 或 `wss://` |
| 避开拥堵或绕路的运营商线路 | `TryPaths = 9` | 端点是 `h2://` 或 `wss://` |
| 叠加几条宽带的带宽 | `MPTCP = yes` | Linux 客户端，走 TCP |

它们可以组合使用。

另有两项优化自动生效：

- **公平排队**（FQ-CoDel）：隧道内的各个连接轮流发送，流量小的和新建的优先，所以下载只会拖慢自己。
- **BBR**：Linux 的默认拥塞控制是 cubic 或 reno 时，wsguard 的 TCP 连接改用 BBR（内核支持的话），不改系统设置。由 nginx 等代理对外连接时，要在系统中自己开启。

### 多个入口

同一个服务端可以从几个地址到达时（例如直连和几个 CDN 域名），全部填上，用逗号分隔，协议可以不同：

```ini
Endpoint = wss://a.example.com/tunnel, wss://b.example.com/tunnel, h3://c.example.com/tunnel
```

客户端同时连接所有入口，流量只走延迟最低的，其余待命。

- 延迟是到服务端的整段往返，每 2 分钟比较一次，快 10% 以上且快 2 ms 以上才换。隧道流量超过约 2 Mbit/s 时不比较。
- 正在用的入口断开时立即切换；没有断开但不再应答时，约 4 秒后切换。隧道内的连接不会断。
- 所有地址必须通向同一个 wsguard 进程，并共用 `Token`。
- 自签名证书的直连入口可以和 CDN 入口混用。证书与 `CertSHA256` 相符就接受，不看域名；不相符时，网址是域名的入口还接受该域名的正式证书，网址是 IP 的入口一律拒绝。

### 指定 IP 或优选域名

在网址前面写上要连接的 IP 或另一个域名，用 `@` 隔开，不需要改系统的 hosts：

```ini
Endpoint = h3://203.0.113.5/tunnel, 192.0.2.1@wss://cdn.example.com/tunnel, fast.example.net@wss://cdn.example.com/tunnel
```

- 它只决定连到哪里。SNI、Host、证书校验和端口仍取自网址。
- IPv6 地址直接写，不加方括号，例如 `2001:db8::1@wss://cdn.example.com/tunnel`。
- 每个入口单独指定，所以同一个网址可以配不同的 IP，作为几个入口填写。
- 连不上时不会改用网址中域名的 IP。需要后备时，再加一个不指定的入口。
- `TryPaths` 只在指定的 IP 上，或者指定的域名解析出的所有 IP 之间挑选。
- CDN 不一定在每个 IP 上都接受你的域名，例如 Cloudflare 会返回 403（错误 1034）。

### 冗余发送：Redundant

小流量的每个包从所有入口各发一份，先到的有效，后到的由 WireGuard 当作重复包丢弃。只要还有一个入口正常，就感觉不到丢包和中断。两个入口的模拟测试结果：

| | 不启用 | 启用 |
|---|---|---|
| 正在用的入口突然没有应答，游戏流量的中断时间 | 3.2 秒 | 无 |
| 同上，同时在满速下载 | 4.0 秒 | 0.4 秒 |
| 丢包 1% 时，99.9% 的应答不超过 | 135 ms | 76 ms |

- 单个连接超过 4 Mbit/s 后只走最快的入口，所以下载不会占用双倍带宽。额外流量每个方向最多 10 Mbit/s。
- 它减少延迟尖峰，不降低平均延迟。各入口的延迟越接近，效果越好。
- 各入口共用的线路（例如家里到运营商这一段）出问题时，它帮不上忙。共用的带宽被下载占满时，延迟反而略高。

### 多条连接：Connections

每个入口同时使用几条 WebSocket 连接，最多 8 条。隧道内的每个连接固定走其中一条，所以丢包重传只耽误同一条上的流量。单个下载不会因此变快；多线程跑满线路时，延迟尖峰会更高。

### 线路优选：TryPaths

运营商的两点之间常有多条线路（ECMP），每条新连接按源端口等信息落到其中一条，质量可能差很多。设置后，客户端每 2 分钟另开 9 到 32 条连接，和当前连接同时测约 4 秒，换到最快的一条，其余关闭。

- 这个数是每轮新开连接的总上限。有多个入口或多条连接时，它们轮流挑选，不会相乘。
- 服务端域名有多个 IP 时（CDN 很常见，包括 IPv4 和 IPv6），这些连接会轮流分给所有 IP，所以也能避开绕路的 IP。断线重连时，先连上次选中的那个。
- 数值越大，越容易碰到好线路：假设 8 条线路中只有一条好，试 9 次碰到的机会约 70%，试 32 次约 99%。
- 测的是经过 CDN 或代理到服务端的整段往返，换线条件与多个入口相同，换的时候不中断。
- 日志中的 `keeping the path: 45ms, others [46ms 45ms 90ms …]` 是首次比较的结果。各条线路总是差不多时，不需要这个功能。

### 带宽叠加：MPTCP

Linux 内核会把同一条 TCP 连接的数据分到几个网络上，单线程下载也能叠加，其中一个网络断开时连接不会断。用于 `wss://` 和 `h2://`，h3 是 UDP，不适用。**实际的叠加效果还没有测试过**，只验证了不支持时会自动改用普通 TCP。

- **服务端**在 Linux 上不需要设置，一个公网 IP 就够。
- **中间的代理**也必须支持并开启 MPTCP：nginx 1.29.7 起用 `listen 443 ssl multipath;`，HAProxy 3.1 起用 `bind mptcp@:443`。没有证据表明 Cloudflare 支持。
- **内核**至少 5.6，建议两端都用 6.9 以上，更旧的版本在带宽占满时延迟会更高。
- **每个网络**都要有自己的默认路由，反向路径过滤不能是严格模式（`sysctl net.ipv4.conf.eth1.rp_filter=2`）。

客户端要把其他网络的地址告诉内核。NetworkManager 1.40 起会自动完成，否则每个额外的网络执行一条（不要添加隧道自己的地址）：

```sh
ip mptcp endpoint add 192.168.2.10 dev eth1 subflow
```

日志出现 `using Multipath TCP` 就是用上了，再用 `ss -tani | grep mptcp` 查看建立了几条子连接。各网络的延迟相差很大时，延迟会变高，所以游戏更适合用 `Redundant`。

## 全局代理

生成服务端配置时选择“全部流量”即可。已有的配置这样改：

```ini
# 服务端 [Interface]
NAT = yes

# 客户端 [Interface]
DNS = 1.1.1.1, 8.8.8.8
# 客户端 [Peer]
AllowedIPs = 0.0.0.0/0, ::/0
```

- **服务端地址自动绕过隧道。** 绕过的是 wsguard 自己的连接，而不是服务端的 IP，所以 CDN 更换 IP 时不受影响，同一 IP 上的其他网站仍走隧道。
- **断线时流量不会改走直连。** 程序正常退出后，路由恢复原样。
- **局域网和入站连接照常工作。** 从外部连进来的 SSH、网站和 Docker 映射的端口等，仍从原网卡回复。
- **UDP 服务可能例外。** 有些 UDP 服务回复时不指定源地址，会被送进隧道。在 Linux 客户端上用 `DirectUDPPorts` 列出它们的端口即可，这些端口发出的数据都不经过隧道。Windows 不支持这一项。
- **IPv6**：服务端有公网 IPv6 时，用 `wsguard-manage config` 给隧道加上 IPv6 网段，就能访问 IPv6 网站。没有时也建议保留 `::/0`，避免 IPv6 流量绕过隧道。
- **DNS**：Linux 需要 systemd-resolved 或 resolvconf。Windows 可能同时查询其他网卡的 DNS 服务器，不能保证没有 DNS 泄漏。

<details>
<summary>系统要求和实现细节</summary>

- **Linux 客户端**用 fwmark 和策略路由，需要完整的 iproute2，BusyBox 自带的 `ip` 不够。保留端口转发的回复路径需要 iptables 或 nft。优先级数字大于 29540 的自定义 `ip rule` 会排在隧道的规则之后。
- **Windows 客户端**把 wsguard 的连接绑定到能到达服务端的物理网卡。
- **Linux 服务端**的 NAT 使用 iptables 和 ip6tables，没有时用 nft。它会打开系统的 IP 转发，退出时删除规则，但不关闭转发。打开 IPv6 转发时，会把靠路由通告上网的网卡设为 `accept_ra=2`，否则服务器会丢失 IPv6 默认路由。
- **Windows 服务端**的 NAT 在程序内部完成，支持 TCP、UDP 和 ping，不修改系统设置，不会与 Hyper-V 或 Docker 冲突，但 CPU 占用比系统 NAT 高。客户端访问服务器自己的地址时，仍受 Windows 防火墙限制。

</details>

## 反向代理与 CDN

| 前端 | WebSocket（h2、wss） | HTTP/3（h3） |
|---|---|---|
| nginx | 可用，走 HTTP/1.1 | 不能七层代理；可以用 `stream` 四层转发 UDP，或让 UDP 443 直达 wsguard |
| HAProxy | 可用，走 HTTP/2 | 不支持 |
| Cloudflare 等 CDN | 可用，建议直接用 `wss://` | 不支持，`https://` 会自动改用 WebSocket |

nginx 的配置见 [nginx.conf](examples/nginx.conf)。推荐把 TCP 443 交给 nginx，UDP 443 留给 wsguard：

```ini
ProxyListen = 127.0.0.1:8080
Listen = :443
Protocols = h3
```

- `ProxyListen` 信任 `X-Forwarded-For`，只能让反向代理访问到。
- 使用 CDN 时，让它回源到 nginx 或 `Listen`。CDN 后面的 nginx 应配置 `realip` 模块，否则握手限速看到的是 CDN 节点的地址。
- 使用前请确认 CDN 的服务条款允许这类流量。

## 性能

以下都用当前版本测得，取中位数。隧道内外的 TCP 都是模拟的，所以只适合比较相对差别，不代表真实线路的速度。

**丢包的影响**：线路 50 Mbit/s、往返 40 ms，隧道内一个下载。延迟是下载期间另一条小流量的单向延迟，写作 p50 / p99，线路本身占 20 ms。

| 随机丢包 | 吞吐（Mbit/s）：原生 UDP | h3 | wss | 延迟（ms）：原生 UDP | h3 | wss |
|---|---|---|---|---|---|---|
| 0% | 44.9 | 43.7 | 43.7 | 47 / 60 | 47 / 68 | 46 / 194 |
| 0.1% | 13.3 | 11.1 | 11.1 | 20 / 52 | 21 / 81 | 66 / 210 |
| 1% | 2.9 | 2.7 | 2.9 | 20 / 23 | 21 / 135 | 162 / 412 |
| 3% | 1.4 | 1.2 | 1.2 | 20 / 21 | 23 / 173 | 246 / 707 |

- 吞吐相差不大，但丢包时 h3 的延迟远低于 wss。h2 与 wss 接近。wss 的 p99 每次测量波动较大。
- 模拟的是 Linux，它能把未发送的数据留在 wsguard 的队列里（`TCP_NOTSENT_LOWAT`），所以满载延迟较低。Windows 没有这个功能。经过 CDN 或 nginx 时，代理自己的缓冲也不受控制。

**多条连接的作用**：线路 500 Mbit/s、往返 40 ms，隧道内 8 个下载，使用 wss。

| 随机丢包 | 吞吐（Mbit/s）：1 条连接 | 4 条 | 8 条 | 延迟（ms）：1 条连接 | 4 条 | 8 条 |
|---|---|---|---|---|---|---|
| 0% | 446 | 444 | 443 | 38 / 40 | 50 / 179 | 55 / 113 |
| 0.01% | 61 | 250 | 323 | 35 / 219 | 27 / 112 | 23 / 102 |

**CPU 决定的上限**：不经过真实网络，两端在同一台 Windows 11 电脑上（Ryzen 9 7845HX），含 WireGuard 加密，隧道 MTU 1280。

| | 原生 UDP | h3 | h2 | wss |
|---|---|---|---|---|
| 1 个客户端（Mbit/s） | 699 | 342 | 2695 | 3397 |
| 16 个客户端（Mbit/s） | 3503 | 1781 | 5360 | 5724 |
| 1 个客户端，64 字节小包（千包/秒） | 70 | 198 | 968 | 1032 |
| 1 个客户端占用的 CPU 核数，两端合计 | 2.7 | 5.0 | 5.6 | 3.7 |
| 传输层往返延迟，中位数（µs） | 57 | 137 | 103 | 77 |

- WebSocket 会把正在排队的多个包合并成一次写出，所以比 Windows 上逐包发送的 UDP 快得多。没有排队时立即发出，不会为了合并而等待。
- 各次测量会相差约 1.5 倍。h3 在这项测试中偶尔只有约 7 Mbit/s，原因没有查明。

**WebSocket 发送端**

WSL2（Ryzen 9 7845HX）单核，5 次的中位数。HTTP/1.1 服务端每次从入队到写出 11 个 1392 字节的包，写入内存，不含 TLS 和网络延迟。

| 模式 | 每 11 个包耗时（ns） | 分配字节数 | 写入次数 |
|---|---:|---:|---:|
| `standard` | 2129 | 0 | 1 |
| `efficient` | 1839 | 0 | 1 |
| `smooth` | 2120 | 0 | 2 |

第二条命令可替换模式比较满载延迟。使用 `smooth` 时还可加 `-bulk-mbps 32` 比较控制发送节奏的效果。

```sh
go test ./httpbind -run '^$' -bench '^BenchmarkH1Batch$' -benchmem -cpu 1 -benchtime 500ms -count 5
go run ./cmd/bench -via wss -performance smooth -pool 2 -streams 12 -mbps 90 -rtt 60ms -loss 0 -conns 10 -parallel 1 -t 4s
```

<details>
<summary>重现这些测试</summary>

```sh
go run ./cmd/bench -via udp,h3,h2,wss -loss 0,0.1,1,3 -seeds 5
go run ./cmd/bench -mbps 500 -streams 8 -pool 4 -via wss -loss 0,0.01 -seeds 4 -parallel 1 -mtu 1360 -t 6s
go run ./cmd/bench -loopback -seeds 5 -t 500ms
```

第一项的隧道 MTU 是 1280。模拟的线路不支持路径 MTU 探测，设为 1360 时 h3 的整包会一直拆成两份，结果偏低；真实的 UDP 套接字上只在连接后的头一秒内如此。

</details>

## 开发

| 目录 | 内容 |
|---|---|
| `httpbind/` | 传输层，实现了 wireguard-go 的 `conn.Bind`，可以单独嵌入其他程序；服务端是一个 `http.Handler` |
| `cmd/wsguard/` | 命令行程序 |
| `cmd/wsguard-gui/` | Windows 图形界面，不含隧道和传输的代码 |
| `cmd/bench/` | 性能测试，在进程内完成，不需要特权 |
| `internal/usernat/` | Windows 服务端的用户态 NAT，基于 gVisor |
| `internal/netem/` | 模拟限速、延迟和丢包的链路，基于 gVisor |
| `internal/netstack/` | 创建进程内的 TCP/IP 协议栈，供上面两个包和测试使用 |
| `internal/config/` | 读取配置文件和密钥 |

- 测试：`go test ./...`。升级 Go 或依赖后务必重新运行，因为有两处依赖标准库的内部行为：Go 的 HTTP/2 服务端默认关闭扩展 CONNECT，由 `httpbind/internal/xconnect` 在初始化时打开，对整个进程生效；标准客户端发不出这种请求，所以 h2 客户端是自己实现的（`httpbind/h2client.go`）。
- 遵循的标准：WebSocket 为 RFC 6455 和 RFC 8441，HTTP/3 为 WebTransport 数据报（不支持 WebTransport 流）。
- 实测过互通的软件：nginx 1.26.3、HAProxy 3.0.11、Chromium 156 的 `WebTransport` API、Node 24 的 HTTP/2 客户端。

## 许可证

MIT，见 [LICENSE](LICENSE)。
