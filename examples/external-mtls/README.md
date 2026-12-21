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

The example uses the Go SDK's `kmsclient.MTLSConfig` and the generated gRPC
`WhoAmI` client. It logs the verified identity, certificate serial and expiry.
When the certificate renews, look for a new serial under the same identity.
It never sends a token or reads any secrets.

Every 30 seconds the program reopens the mounted paths. A changed certificate
chain or server CA bundle triggers a fresh connection. Only a successful
`WhoAmI` for the expected mTLS client replaces the active channel. If the files
are temporarily mismatched, the program retries while the old certificate
remains valid. It exits on initial failure or if renewal fails at expiry.

Choose an `--interval` shorter than the time between renewal and expiry. In
a service, coordinate the swap with in-flight requests and reestablish any
watches on the new channel. This example owns the connection in one goroutine.

Run `go test -race ./examples/external-mtls` for a local renewal test with a
temporary CA and loopback gRPC server.
