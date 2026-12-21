# Follow a workload certificate through renewal

After [configuring external mTLS](../../docs/external-mtls.md), run this example
from the repository root in a workload with the certificate volume mounted.
The CA file verifies the KMS server. The certificate chain and private key
belong to the workload.

```sh
go run ./examples/external-mtls \
  --endpoint kms.internal:8443 --identity billing-api \
  --ca /etc/kms/server-ca.crt \
  --cert /var/run/secrets/spiffe.io/tls.crt \
  --key /var/run/secrets/spiffe.io/tls.key
```

The example sets `ReloadingMTLS` and registers a watch once. It requires the
expected mTLS client identity and a home namespace. The SDK reopens all
three paths every 30 seconds, verifies any replacement with `WhoAmI` and
resumes the watch. Use `--interval` to check more frequently for short-lived
certificates. Allow enough time to retry a partial update before expiry.

Update a test parameter before and after renewal. The example logs change
revisions and the SDK logs renewal and expiry information. Check the new
serial under the same identity in KMS admin status or audit. No token is
needed. Keep private keys and admin credentials out of application logs.

Run `go test -race ./examples/external-mtls` for a local renewal test with a
temporary CA and loopback gRPC server.
