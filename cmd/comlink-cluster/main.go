package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/WillBeebe/comlink/internal/cluster"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	config := flag.String("config", "", "private JSON configuration")
	operation := flag.String("operation", "serve", "serve, join, drain, recover or rebalance")
	owner := flag.String("owner", "", "worker identity for lifecycle operation")
	flag.Parse()
	cfg, err := cluster.Load(*config)
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if *operation == "serve" {
			err = cluster.Run(ctx, cfg)
		} else {
			err = cluster.Operate(ctx, cfg, *operation, *owner)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cluster operation failed:", err)
		os.Exit(1)
	}
}
