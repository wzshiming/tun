# tun

Captures a machine's IP traffic into a TUN device for your program to serve flow by flow. Stopping it restores the system.

## Command

`cmd/tun` captures the machine's traffic, sends each flow straight on through the physical interface, and logs it. If it runs without administrator privileges, it asks for them.

```bash
go install github.com/wzshiming/tun/cmd/tun@latest
```

```bash
tun
```

Once the flows are being served, it says so at <http://198.18.0.2/> and `http://[fd00:6a77:7761::2]/`. Ctrl-C stops it and removes the device and its routes. If a run was killed before it could clean up, `tun -clean` removes the Linux policy rules it left behind.

Common flags (`tun -h` lists them all):

| Flag | Default | |
| --- | --- | --- |
| `-addr` | `198.18.0.1/30`, `fd00:6a77:7761::1/64` | the TUN's addresses, one per family, repeatable |
| `-mtu` | `1500` | the TUN's MTU |
| `-bypass` | loopback, link-local and multicast | destinations left to the existing routes |
| `-include` | the NAT64 prefixes | destinations within `-bypass` that are captured anyway |
| `-dns` | the server each query is addressed to | DNS servers that every query to port 53 is sent to over TCP |
| `-dns-filter-ipv4`, `-dns-filter-ipv6` | off | strip one family's addresses from DNS answers |
| `-max-udp-sessions`, `-max-icmp-sessions` | `4096`, `1024` | how many sessions may be live at once |

## Library

`Open` configures the device and `Serve` passes each TCP connection, UDP flow and ICMP echo session to a [`netflow.Handler`](https://pkg.go.dev/github.com/wzshiming/netflow). The connections a handler opens must not go back into the TUN, and package `bypass` makes sure of that.

```go
func main() {
	// Package elevated runs this program's own executable as the privileged helper.
	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
		os.Exit(elevated.Helper(os.Args[2:]))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg := tun.DefaultConfig()
	dev, err := elevated.Open(ctx, cfg) // tun.Open when already root/administrator
	if err != nil {
		log.Fatal(err)
	}

	capture := tun.CaptureRoutes(cfg)
	dialer := bypass.NewDialer(capture)
	listen := bypass.NewListenConfig(capture)

	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: dialer.DialContext})
	mux.Handle("udp", "", &udp.Handler{DialContext: dialer.DialContext, ListenPacket: listen.ListenPacket})

	// Serve closes the device, which restores the routes, once ctx ends.
	if err := tun.Serve(ctx, dev, mux, tun.Options{}); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
```

This is the package's `Example`, compiled with its tests. For the full API, see the [documentation](https://pkg.go.dev/github.com/wzshiming/tun).

## Platforms

| | Device | Notes |
| --- | --- | --- |
| macOS | `utun` | the system picks the `utunN` name; a scoped default route keeps following the default interface when the machine moves to another network |
| Linux | `/dev/net/tun` | configured over netlink; the capture routes live in a table of their own, which policy rules send what the main table's default would route to |
| Windows | `wintun` | [Wintun](https://www.wintun.net) is embedded in the binary |

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
