# tun

Captures a machine's IP traffic into a TUN device for your program to serve flow by flow.

## Platforms

| | Prompt | Notes |
| --- | --- | --- |
| macOS | `osascript` | the helper hands the device descriptor to the parent and stays until the device closes; bypass follows default-route changes from the routing socket |
| Linux | `pkexec` | as macOS; configures the device over netlink, with no `ip` command; the bypass default interface follows policy routing (`ip rule`) and its changes, announced over netlink; unprivileged `SO_BINDTODEVICE` needs kernel 5.7+ |
| Windows 10+ | UAC on each `Open` | 386, amd64 and arm64; the elevated helper runs a Wintun adapter and relays packets to the parent over a token-checked loopback connection; the first `Open` installs the Wintun driver; bypass follows default-route changes from `NotifyRouteChange2` and `NotifyIpInterfaceChange` |

## License

Licensed under the MIT License. See [LICENSE](LICENSE) for the full license text.
