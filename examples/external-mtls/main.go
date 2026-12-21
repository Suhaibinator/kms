// Command external-mtls follows a mounted client certificate through renewal.
// One goroutine owns the channel, including any work done with it.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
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

type workload struct {
	endpoint, identity string
	ca, cert, key      string
	conn               *grpc.ClientConn
	config             *tls.Config
	expires            time.Time
}

func (w *workload) run(ctx context.Context, interval time.Duration) error {
	defer func() {
		if w.conn != nil {
			_ = w.conn.Close()
		}
	}()
	for {
		if err := w.refresh(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if w.conn == nil || !time.Now().Before(w.expires) {
				return err
			}
			log.Printf("renewal failed, retrying before %s: %v", w.expires, err)
		}
		// In an application, issue RPCs on w.conn here. Recreate any watches
		// on the replacement channel. The old channel retains its old key.
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(min(interval, time.Until(w.expires))):
		}
	}
}

func (w *workload) refresh(ctx context.Context) error {
	// Read the paths again, including after a projected volume symlink swap.
	// MTLSConfig rejects a new certificate paired with the previous key.
	cfg, err := kmsclient.MTLSConfig(w.cert, w.key, w.ca)
	if err != nil {
		return err
	}
	chain := cfg.Certificates[0].Certificate
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	if !time.Now().Before(leaf.NotAfter) {
		return errors.New("mounted client certificate expired")
	}
	if w.config != nil && cfg.RootCAs.Equal(w.config.RootCAs) &&
		slices.EqualFunc(chain, w.config.Certificates[0].Certificate, bytes.Equal) {
		return nil
	}

	// NewClient is lazy. Validate the candidate on the exact channel we
	// intend to use, before retiring the previous channel.
	next, err := grpc.NewClient(w.endpoint, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	me, err := kmsv1.NewAdminServiceClient(next).WhoAmI(ctx, &kmsv1.WhoAmIRequest{})
	if err == nil && (me.GetName() != w.identity || me.GetKind() != "client" || me.GetAuthMethod() != "mtls") {
		err = errors.New("KMS did not confirm the expected mTLS workload identity")
	}
	if err != nil {
		_ = next.Close()
		return err
	}
	old := w.conn
	w.conn, w.config, w.expires = next, cfg, leaf.NotAfter
	if old != nil {
		_ = old.Close()
	}
	log.Printf("connected as %q, client serial %x, expires %s", w.identity, leaf.SerialNumber, w.expires.UTC())
	return nil
}
