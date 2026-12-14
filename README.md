# tun

Captures a machine's IP traffic into a TUN device for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Device | Notes |
| --- | --- | --- |
| macOS | `utun` | the system picks the `utunN` name; a scoped default route keeps following the default interface when the machine moves to another network |
| Linux | `/dev/net/tun` | configured over netlink; the capture routes live in a table of their own, which policy rules send what the main table's default would route to |
| Windows | `wintun` | [Wintun](https://www.wintun.net) is embedded in the binary |

## Stacks

`Serve` terminates the captured flows in one of two ways, chosen with `Options.Stack` (`-stack` of `cmd/tun`):

| | TCP | UDP and ICMP |
| --- | --- | --- |
| `gvisor` (default) | gVisor netstack | gVisor netstack |
| `mixed` | the system's TCP, through a listener on the TUN's address | gVisor netstack |

`mixed` rewrites each TCP connection into one from a peer address of the TUN's subnet to its own listener, so the handler gets a conn of package `net` and the system's congestion control, buffers and offloads; the handler still answers each flow before the system sees its SYN.
A family whose subnet has no address besides the TUN's own, a /32 or /128, stays on gVisor.

Both stacks also cut the per-packet work of bulk TCP:

- On Linux, where the TUN carries a virtio-net header (`IFF_VNET_HDR`), they exchange segmentation offloads with the kernel: gVisor sends TCP segments of up to 64 KiB for the kernel to cut (GSO), takes the kernel's large TCP segments whole instead of cutting them, without checking checksums the kernel vouched for, and `mixed` passes the system's large segments between it and gVisor without cutting them.
- On macOS and Windows, whose TUNs have no offloads and give a packet a read, the TUN is read ahead of the stack in a goroutine of its own; the TCP segments of a flow read meanwhile reach gVisor merged into one (GRO in userspace), and gVisor builds its segments of up to 64 KiB of data at once (gVisor's GSO).
- On Linux, the TUN has a queue a processor, up to 8, which the kernel spreads the flows it sends over; the stack reads and writes each queue in a goroutine of its own. A queue past the first stays detached, getting nothing, until `Serve` reads it, so a TUN read by anything else works as one of a queue.
- Everywhere, gVisor works on the packets it reads on up to 8 goroutines, one a processor, each taking the flows that hash to it in order: a TCP flow by its addresses and ports, a UDP session by its client's address and port.
- A gVisor TCP connection's receive buffer grows with its rate and round trip up to 8 MiB, past gVisor's 4 MiB, for clients some milliseconds away.
- On Windows, the connections `mixed` hands to the system have a 1 MiB receive buffer: Windows' receive window auto-tuning otherwise holds their window at 128 or 256 KiB, which halves a single upload at random.

## Rules

`Options.Rules` (`-rule` and `-set` of `cmd/tun`) decide what becomes of each TCP connection and UDP flow the routes take into the TUN. They are the rules of [tproxy](https://github.com/wzshiming/tproxy), from package `rule` of [netflow](https://github.com/wzshiming/netflow), written the same way. The first rule that matches a flow decides:

| Action | What becomes of the flow |
| --- | --- |
| `capture` (default) | handed to the handler, with the rule's name in its ctx (`RuleName`, `RuleMux`) |
| `pass` | relayed to its destination off the TUN, by `Options.Direct` or the dialer of package `bypass` |
| `reject` | a TCP connection reset, a UDP flow answered with ICMP port unreachable |

A flow no rule matches is passed. A rule of a protocol (`tls`, `http`, `ssh`, `quic`, ...) or of domains has the flow read for `Options.SniffTimeout` before the rules decide. ICMP echo is handed to the handler whatever the rules, and without any rule every flow is.

```sh
tun -rule 'pass->@reserved' -rule 'reject:quic' -rule 'reject:tls->*.ads.example:443,ads.example:443' -rule tcp -rule udp
```

The rules are split between the system and the process, as tproxy splits them between its packet filter and the process:

- **Routes** (`RuleRoutes`, and `cmd/tun` with `-rule` but without `-route` and `-exclude`): the destinations that a capture or reject rule may match are routed into the TUN. A destination that an earlier rule lets through whatever the traffic to it is, such as `pass->@reserved`, stays with the system's routes and never enters the TUN.
- **Process** (`Serve` with `Options.Rules`): the flows the routes take are decided by everything else the rules match: network, ports, sources, protocol and domain. A rule of a protocol or of domains is always decided here.

With `-route` or `-exclude` given, those decide what reaches the TUN, and a rule only ever sees destinations they route.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
