// Command external-mtls keeps one watch across workload certificate renewals.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Suhaibinator/kms/sdk/go/kmsclient"
)

func main() {
	var w workload
	flag.StringVar(&w.endpoint, "endpoint", "", "KMS gRPC host:port")
	flag.StringVar(&w.identity, "identity", "", "expected KMS client identity")
	flag.StringVar(&w.ca, "ca", "", "CA bundle for the KMS server")
	flag.StringVar(&w.cert, "cert", "", "mounted workload certificate chain")
	flag.StringVar(&w.key, "key", "", "mounted workload private key")
	interval := flag.Duration("interval", 30*time.Second, "time between file checks")
	flag.Parse()
	if w.endpoint == "" || w.identity == "" || w.ca == "" || w.cert == "" || w.key == "" || *interval <= 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := w.run(ctx, *interval); err != nil {
		log.Fatal(err)
	}
}

func (w workload) run(ctx context.Context, interval time.Duration) error {
	client, err := w.connect(interval)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	// Register once. The SDK resumes this subscription on each verified
	// replacement connection. Keep values and resource names out of logs.
	unsubscribe, err := client.Watch(ctx, func(event kmsclient.Event) {
		log.Printf("change at revision %d", event.Revision)
	})
	if err != nil {
		return err
	}
	defer unsubscribe()
	log.Printf("watching as %q", w.identity)
	<-ctx.Done()
	return nil
}

type workload struct {
	endpoint, identity string
	ca, cert, key      string
}

func (w workload) connect(interval time.Duration) (*kmsclient.Client, error) {
	return kmsclient.NewClient(kmsclient.Config{
		Endpoint: w.endpoint,
		ReloadingMTLS: &kmsclient.ReloadingMTLSConfig{
			CertFile: w.cert, KeyFile: w.key, CAFile: w.ca,
			ExpectedIdentity: w.identity,
			PollInterval:     interval,
		},
	})
}
