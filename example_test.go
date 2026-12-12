package tun_test

import (
	"context"
	"log"
	"os"
	"os/signal"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"

	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/elevated"
)

// The machine's TCP and UDP traffic is captured and passed on directly, through sockets that package bypass keeps off the TUN.
// Package elevated prompts for administrator privileges when the process has none; package tun's own Open needs them already.
func Example() {
	// The helper that package elevated launches with the privileges is this program's own executable.
	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
		os.Exit(elevated.Helper(os.Args[2:]))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg := tun.DefaultConfig()
	dev, err := elevated.Open(ctx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("capturing into %s", dev.Interface)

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
