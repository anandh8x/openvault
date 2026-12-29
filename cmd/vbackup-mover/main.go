package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/anandh8x/openvault/internal/mover"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: vbackup-mover listen [port] [idle_seconds]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "listen":
		port := 17770
		idleSeconds := 1800
		if len(os.Args) >= 3 {
			v, err := strconv.Atoi(os.Args[2])
			if err != nil || v < 1 || v > 65535 {
				log.Fatalf("invalid port %q", os.Args[2])
			}
			port = v
		}
		if len(os.Args) >= 4 {
			v, err := strconv.Atoi(os.Args[3])
			if err != nil || v < 0 {
				log.Fatalf("invalid idle seconds %q", os.Args[3])
			}
			idleSeconds = v
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		log.Printf("openvault mover listening on %s (idle timeout %ds, uid=%d)", addr, idleSeconds, os.Getuid())
		srv := mover.NewServer(addr, time.Duration(idleSeconds)*time.Second)
		if err := srv.Run(ctx); err != nil {
			log.Fatalf("server stopped: %v", err)
		}
		log.Println("openvault mover stopped cleanly")
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}
