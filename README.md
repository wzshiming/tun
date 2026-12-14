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

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
