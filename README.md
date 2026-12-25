# tun

Captures a machine's IP traffic into a TUN device for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Device | Notes |
| --- | --- | --- |
| macOS | `utun` | the system picks the `utunN` name; a scoped default route keeps following the default interface when the machine moves to another network |
| Linux | `/dev/net/tun` | configured over netlink; the capture routes live in a table of their own, which policy rules send what the main table's default would route to |
| Windows | `wintun` | [Wintun](https://www.wintun.net) is embedded in the binary |

## Stacks

`Serve` terminates the captured flows in one of three ways, chosen with `Options.Stack` (`-stack` of `cmd/tun`):

| | TCP | UDP | ICMP |
| --- | --- | --- | --- |
| `gvisor` (default) | gVisor netstack | gVisor netstack | gVisor netstack |
| `mixed` | the system's TCP, through a listener on the TUN's address | gVisor netstack | gVisor netstack |
| `system` | the system's TCP, as with `mixed` | directly, without a netstack | gVisor netstack |

`mixed` and `system` rewrite each TCP connection into one from a peer address of the TUN's subnet to a listener of their own, so the handler gets a conn of package `net` and the system's congestion control, buffers and offloads; the handler still answers each flow before the system sees its SYN.
A family whose subnet has no address besides the TUN's own, a /32 or /128, stays on gVisor.

All three also cut the per-packet work of bulk TCP:

- On Linux, where the TUN carries a virtio-net header (`IFF_VNET_HDR`), they exchange segmentation offloads with the kernel: gVisor sends TCP segments of up to 64 KiB for the kernel to cut (GSO), takes the kernel's large TCP segments whole instead of cutting them, without checking checksums the kernel vouched for, and `mixed` and `system` pass the system's large segments between it and gVisor without cutting them.
- On macOS and Windows, whose TUNs have no offloads and give a packet a read, the TUN is read ahead of the stack in a goroutine of its own; the TCP segments of a flow read meanwhile reach gVisor merged into one (GRO in userspace), and gVisor builds its segments of up to 64 KiB of data at once (gVisor's GSO).
- On Linux, the TUN has a queue a processor, up to 8, which the kernel spreads the flows it sends over; the stack reads and writes each queue in a goroutine of its own. A queue past the first stays detached, getting nothing, until `Serve` reads it, so a TUN read by anything else works as one of a queue.
- Everywhere, gVisor works on the packets it reads on up to 8 goroutines, one a processor, each taking the flows that hash to it in order: a TCP flow by its addresses and ports, a UDP session by its client's address and port.
- A gVisor TCP connection's receive buffer grows with its rate and round trip up to 8 MiB, past gVisor's 4 MiB, for clients some milliseconds away.
- On Windows, the connections `mixed` and `system` hand to the system have a 1 MiB receive buffer: Windows' receive window auto-tuning otherwise holds their window at 128 or 256 KiB, which halves a single upload at random. Their send buffer is 1 MiB too, so that a relay reads on while the client takes what it wrote.

With `system`, a UDP datagram does not pass through gVisor on its way in or out: the goroutine that reads it from the TUN hands it to its session, and the one that sends a reply writes it to the TUN, both in a packet of its own.
gVisor takes what is left: the datagrams that come in fragments, behind IPv4 options or IPv6 extension headers, or to multicast addresses, and the replies over the MTU, which it fragments, with those after them of their session, which keeps them in order.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
