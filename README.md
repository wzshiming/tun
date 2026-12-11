# tun

Captures a machine's IP traffic into a TUN device for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Device | Notes |
| --- | --- | --- |
| macOS | `utun` | the system picks the `utunN` name; a scoped default route keeps following the default interface when the machine moves to another network |
| Linux | `/dev/net/tun` | configured over netlink; the capture routes live in a table of their own, which policy rules send what the main table's default would route to |
| Windows | `wintun` | [Wintun](https://www.wintun.net) is embedded in the binary |

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
