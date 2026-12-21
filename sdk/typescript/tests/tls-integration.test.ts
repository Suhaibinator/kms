import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import {
  copyFileSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type handleBidiStreamingCall,
  type handleUnaryCall,
  Server,
  ServerCredentials,
  type UntypedServiceImplementation,
} from "@grpc/grpc-js";
import { describe, expect, it, vi } from "vitest";
import {
  AdminServiceService,
  type ConfigurationReleaseServiceServer,
  ConfigurationReleaseServiceService,
  InstanceReleaseTarget,
  ParameterServiceService,
  type PutParameterRequest,
  type PutParameterResponse,
  type SubscribeEvent,
  type SubscribeRequest,
  WatchServiceService,
  type WhoAmIRequest,
  type WhoAmIResponse,
} from "../src/generated/kms.js";
import { KmsClient, KmsError, mtlsFromFiles, tlsFromBytes, tlsFromFiles } from "../src/index.js";
import { waitFor } from "./helpers/fake-transport.js";

describe("gRPC TLS integration", () => {
  it("authenticates a bearer client over server-authenticated TLS", async () => {
    const directory = mkdtempSync(join(tmpdir(), "kms-sdk-tls-"));
    const paths = createCertificateFixture(directory);
    const server = new Server();
    let calls = 0;
    const whoAmI: handleUnaryCall<WhoAmIRequest, WhoAmIResponse> = (call, callback) => {
      calls += 1;
      expect(call.metadata.get("authorization")).toEqual(["Bearer server-auth-token"]);
      callback(null, {
        name: "sdk-token-client",
        kind: "client",
        namespace: { env: "prod", app: "api" },
        authMethod: "token",
      });
    };
    server.addService(AdminServiceService, {
      whoAmI,
    } as UntypedServiceImplementation);

    const credentials = ServerCredentials.createSsl(
      readFileSync(paths.caCert),
      [
        {
          private_key: readFileSync(paths.serverKey),
          cert_chain: readFileSync(paths.serverCert),
        },
      ],
      false,
    );
    const port = await bind(server, credentials);
    const client = new KmsClient({
      endpoint: `127.0.0.1:${port}`,
      token: "server-auth-token",
      credentials: tlsFromFiles(paths.caCert),
      timeoutMs: 2_000,
      channelOptions: localTlsChannelOptions(),
    });

    try {
      await expect(client.whoAmI()).resolves.toEqual({
        identity: "sdk-token-client",
        kind: "client",
        namespace: "prod/api",
        authMethod: "token",
      });
      expect(calls).toBe(1);
    } finally {
      await client.close();
      await shutdown(server);
      rmSync(directory, { recursive: true, force: true });
    }
  }, 15_000);

  it("authenticates a public client over mTLS and rejects a client without a certificate", async () => {
    const directory = mkdtempSync(join(tmpdir(), "kms-sdk-mtls-"));
    const paths = createCertificateFixture(directory);
    const ca = readFileSync(paths.caCert);
    const server = new Server();
    let calls = 0;
    const whoAmI: handleUnaryCall<WhoAmIRequest, WhoAmIResponse> = (call, callback) => {
      calls += 1;
      expect(call.metadata.get("authorization")).toEqual(["Bearer integration-token"]);
      callback(null, {
        name: "sdk-integration",
        kind: "client",
        namespace: { env: "prod", app: "api" },
        authMethod: "mtls",
      });
    };
    server.addService(AdminServiceService, {
      whoAmI,
    } as UntypedServiceImplementation);

    const port = await bind(server, serverMtls(paths));
    const endpoint = `127.0.0.1:${port}`;
    const client = new KmsClient({
      endpoint,
      token: "integration-token",
      credentials: mtlsFromFiles(paths.clientCert, paths.clientKey, paths.caCert),
      timeoutMs: 2_000,
      channelOptions: localTlsChannelOptions(),
    });
    const certificateLessClient = new KmsClient({
      endpoint,
      credentials: tlsFromBytes(ca),
      timeoutMs: 250,
      channelOptions: {
        ...localTlsChannelOptions(),
        "grpc.initial_reconnect_backoff_ms": 25,
        "grpc.max_reconnect_backoff_ms": 25,
      },
    });

    try {
      await expect(client.whoAmI()).resolves.toEqual({
        identity: "sdk-integration",
        kind: "client",
        namespace: "prod/api",
        authMethod: "mtls",
      });
      await expect(certificateLessClient.whoAmI()).rejects.toBeInstanceOf(KmsError);
      expect(calls).toBe(1);
    } finally {
      await Promise.allSettled([client.close(), certificateLessClient.close()]);
      await shutdown(server);
      rmSync(directory, { recursive: true, force: true });
    }
  }, 15_000);

  it("requires a valid polling interval and a tokenless client for renewal", () => {
    for (const reloadIntervalMs of [0, -1, 1.5, Number.NaN, 2 ** 31]) {
      expect(() => mtlsFromFiles("cert", "key", "ca", { reloadIntervalMs })).toThrow(
        /reloadIntervalMs/,
      );
    }
    const credentials = mtlsFromFiles("cert", "key", "ca", { reloadIntervalMs: 1000 });
    expect(() => new KmsClient({ endpoint: "kms:8443", credentials, token: "token" })).toThrow(
      /tokenless/,
    );
  });

  it("checks a configured identity on startup and stops sending calls at expiry", async () => {
    const directory = mkdtempSync(join(tmpdir(), "kms-sdk-mtls-identity-"));
    const paths = createCertificateFixture(directory);
    const server = new Server();
    let calls = 0;
    const whoAmI: handleUnaryCall<WhoAmIRequest, WhoAmIResponse> = (_call, callback) => {
      calls++;
      callback(null, {
        name: "api",
        namespace: { env: "prod", app: "api" },
        kind: "client",
        authMethod: "mtls",
      });
    };
    server.addService(AdminServiceService, { whoAmI } as UntypedServiceImplementation);
    const port = await bind(server, serverMtls(paths));
    const warnings: string[] = [];
    const connect = (expectedIdentity: string) =>
      new KmsClient({
        endpoint: `127.0.0.1:${port}`,
        credentials: mtlsFromFiles(paths.clientCert, paths.clientKey, paths.caCert, {
          reloadIntervalMs: 30_000,
          expectedIdentity,
        }),
        channelOptions: localTlsChannelOptions(),
        logger: { warn: (message) => warnings.push(message) },
      });
    const wrong = connect("worker");
    const right = connect("api");
    const clock = vi.spyOn(Date, "now");
    try {
      await expect(wrong.whoAmI()).rejects.toMatchObject({ code: "unavailable" });
      await expect(right.whoAmI()).resolves.toMatchObject({ identity: "api" });
      expect(warnings).toHaveLength(1);
      // The polling interval has not elapsed. The request must still fail locally.
      const leaf = new X509Certificate(readFileSync(paths.clientCert));
      clock.mockReturnValue(Date.parse(leaf.validTo));
      await expect(right.whoAmI()).rejects.toMatchObject({ code: "unavailable" });
      expect(calls).toBe(3); // two probes, one user RPC
    } finally {
      clock.mockRestore();
      await Promise.all([wrong.close(), right.close()]);
      await shutdown(server);
      rmSync(directory, { recursive: true, force: true });
    }
  }, 15_000);

  it("bounds each caller's startup wait and cancels a pending probe on close", async () => {
    const directory = mkdtempSync(join(tmpdir(), "kms-sdk-mtls-close-"));
    const paths = createCertificateFixture(directory);
    const server = new Server();
    let probes = 0;
    let cancelled = false;
    const whoAmI: handleUnaryCall<WhoAmIRequest, WhoAmIResponse> = (call) => {
      probes++;
      call.once("cancelled", () => {
        cancelled = true;
      });
    };
    server.addService(AdminServiceService, { whoAmI } as UntypedServiceImplementation);
    const port = await bind(server, serverMtls(paths));
    const client = new KmsClient({
      endpoint: `127.0.0.1:${port}`,
      credentials: mtlsFromFiles(paths.clientCert, paths.clientKey, paths.caCert, {
        reloadIntervalMs: 50,
      }),
      channelOptions: localTlsChannelOptions(),
      timeoutMs: 10_000,
    });
    try {
      const pending = client.whoAmI().catch((error: unknown) => error);
      await waitFor(() => probes === 1, 5_000);
      await expect(client.whoAmI({ deadline: new Date(Date.now() + 20) })).rejects.toMatchObject({
        code: "deadline_exceeded",
      });
      expect(cancelled).toBe(false);
      await client.close();
      await waitFor(() => cancelled, 5_000);
      expect(await pending).toBeInstanceOf(Error);
      expect(probes).toBe(1);
    } finally {
      await client.close();
      await shutdown(server);
      rmSync(directory, { recursive: true, force: true });
    }
  }, 15_000);

  it("renews a projected mTLS pair, drains writes and resumes both watches", async () => {
    const directory = mkdtempSync(join(tmpdir(), "kms-sdk-rotation-"));
    const paths = createCertificateFixture(directory);
    const other = issueClientCertificate(directory, "other");
    const stale = issueClientCertificate(directory, "stale");
    const renewed = issueClientCertificate(directory, "renewed");
    const serial = (file: string) => new X509Certificate(readFileSync(file)).serialNumber;
    const originalSerial = serial(paths.clientCert);
    const otherSerial = serial(other.clientCert);
    const staleSerial = serial(stale.clientCert);
    const renewedSerial = serial(renewed.clientCert);
    const mount = join(directory, "..data");
    // Kubernetes updates the symlink, not the files a watcher originally opened.
    const project = (pair: Pick<CertificatePaths, "clientCert" | "clientKey">) => {
      const version = mkdtempSync(join(directory, "version-"));
      copyFileSync(pair.clientCert, join(version, "tls.crt"));
      copyFileSync(pair.clientKey, join(version, "tls.key"));
      symlinkSync(version, join(directory, "..next"), "dir");
      renameSync(join(directory, "..next"), mount);
    };
    project(paths);

    const server = new Server();
    const namespace = { env: "prod", app: "api" };
    const probes = new Set<string>();
    const writes: [string, string][] = [];
    const registrations: [string, bigint][] = [];
    const sessions: [string, string, bigint][] = [];
    let finishWrite: (() => void) | undefined;
    const whoAmI: handleUnaryCall<WhoAmIRequest, WhoAmIResponse> = (call, callback) => {
      const peer = call.getAuthContext().sslPeerCertificate?.serialNumber ?? "";
      probes.add(peer);
      // Another valid pair lands while a successful probe is in flight.
      // The superseded connection must never serve application traffic.
      if (peer === staleSerial) project(renewed);
      callback(null, {
        name: peer === otherSerial ? "other-client" : "sdk-integration",
        kind: "client",
        namespace,
        authMethod: "mtls",
      });
    };
    const putParameter: handleUnaryCall<PutParameterRequest, PutParameterResponse> = (
      call,
      callback,
    ) => {
      writes.push([
        call.request.value,
        call.getAuthContext().sslPeerCertificate?.serialNumber ?? "",
      ]);
      const finish = () => callback(null, { version: 1n, revision: 1n });
      if (call.request.value === "held") finishWrite = finish;
      else finish();
    };
    const subscribe: handleBidiStreamingCall<SubscribeRequest, SubscribeEvent> = (call) => {
      call.on("data", (request: SubscribeRequest) => {
        if (!request.namespaces.length) return;
        const peer = call.getAuthContext().sslPeerCertificate?.serialNumber ?? "";
        registrations.push([peer, request.lastSeenRevision]);
        if (request.lastSeenRevision === 0n) {
          call.write({ event: { $case: "snapshot", value: { parameters: [] } }, revision: 1n });
        }
        const revision = peer === originalSerial ? 2n : 3n;
        call.write({
          event: {
            $case: "change",
            value: {
              ref: { namespace, key: "watched" },
              changeType: "put",
              value: peer,
              version: revision,
              contentType: "text/plain",
              label: "",
            },
          },
          revision,
        });
      });
      call.on("end", () => call.end());
    };
    server.addService(AdminServiceService, { whoAmI } as UntypedServiceImplementation);
    server.addService(ParameterServiceService, { putParameter } as UntypedServiceImplementation);
    server.addService(WatchServiceService, { subscribe } as UntypedServiceImplementation);
    // An inactive release loader still owns a session and a replay cursor.
    const release: Pick<
      ConfigurationReleaseServiceServer,
      "registerReleaseSession" | "getInstanceRelease" | "watchRelease"
    > = {
      registerReleaseSession: (_call, callback) => callback(null, { pinCapable: true }),
      getInstanceRelease: (_call, callback) =>
        callback(null, InstanceReleaseTarget.create({ targetRevision: 7n })),
      watchRelease(call) {
        call.on("data", ({ request }) => {
          if (request?.$case !== "register") return;
          const peer = call.getAuthContext().sslPeerCertificate?.serialNumber ?? "";
          sessions.push([peer, request.value.sessionId, request.value.lastSeenRevision]);
          call.write({
            revision: 8n,
            event: { $case: "heartbeat", value: { serverTimeUnixMs: 1n } },
          });
        });
        call.on("end", () => call.end());
      },
    };
    server.addService(ConfigurationReleaseServiceService, release);
    const port = await bind(server, serverMtls(paths));
    const warnings: string[] = [];
    const client = new KmsClient({
      endpoint: `127.0.0.1:${port}`,
      credentials: mtlsFromFiles(join(mount, "tls.crt"), join(mount, "tls.key"), paths.caCert, {
        reloadIntervalMs: 50,
      }),
      channelOptions: localTlsChannelOptions(),
      logger: { warn: (message) => warnings.push(message) },
      timeoutMs: 10_000,
    });

    const loader = await client.createReleaseLoader({ name: "runtime", schemaVersion: 0n });
    const running = loader
      .run(() => {
        throw new Error("unexpected release");
      })
      .catch((error: unknown) => error);
    try {
      const events: string[] = [];
      await client.watch((event) => {
        if (event.type === "put") events.push(event.value);
      });
      await waitFor(() => events.length === 1 && sessions.length === 1, 5_000);
      project({ clientCert: renewed.clientCert, clientKey: paths.clientKey });
      await waitFor(() => warnings.some((message) => /mTLS reload failed/.test(message)), 5_000);
      await client.putParameter("setting", "mismatched");
      project(other);
      await waitFor(() => probes.has(otherSerial), 5_000);
      await client.putParameter("setting", "different-identity");

      // Hold a mutation on the old connection across the handover. It must
      // finish there exactly once while new writes use the replacement.
      const pending = client.putParameter("setting", "held").catch((error: unknown) => error);
      await waitFor(() => finishWrite !== undefined, 5_000);
      project(stale);
      await waitFor(() => events.includes(renewedSerial), 5_000);
      expect(probes.has(staleSerial)).toBe(true);
      await client.putParameter("setting", "renewed");
      finishWrite?.();
      expect(await pending).toEqual({ version: 1n, revision: 1n });
      expect(writes).toEqual([
        ["mismatched", originalSerial],
        ["different-identity", originalSerial],
        ["held", originalSerial],
        ["renewed", renewedSerial],
      ]);
      expect(events).toEqual([originalSerial, renewedSerial]);
      expect(registrations).toEqual([
        [originalSerial, 0n],
        [renewedSerial, 2n],
      ]);
      await waitFor(() => sessions.length >= 2, 5_000);
      const sessionId = sessions[0]?.[1];
      expect(sessionId).toBeTruthy();
      expect(sessions).toEqual([
        [originalSerial, sessionId, 7n],
        [renewedSerial, sessionId, 8n],
      ]);
      expect(warnings.some((message) => /watch stream ended/.test(message))).toBe(false);
      loader.stop();
      await expect(running).resolves.toMatchObject({ name: "AbortError" });
    } finally {
      loader.stop();
      await client.close();
      await shutdown(server);
      rmSync(directory, { recursive: true, force: true });
    }
  }, 30_000);
});

interface CertificatePaths {
  readonly caCert: string;
  readonly clientCert: string;
  readonly clientKey: string;
  readonly serverCert: string;
  readonly serverKey: string;
}

function serverMtls(paths: CertificatePaths): ServerCredentials {
  return ServerCredentials.createSsl(
    readFileSync(paths.caCert),
    [{ private_key: readFileSync(paths.serverKey), cert_chain: readFileSync(paths.serverCert) }],
    true,
  );
}

function createCertificateFixture(directory: string): CertificatePaths {
  const caCert = join(directory, "ca.crt");
  const caKey = join(directory, "ca.key");
  const serverCert = join(directory, "server.crt");
  const serverKey = join(directory, "server.key");
  const serverRequest = join(directory, "server.csr");
  const serverExtensions = join(directory, "server.ext");

  openssl([
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    caKey,
    "-out",
    caCert,
    "-days",
    "1",
    "-sha256",
    "-subj",
    "/CN=KMS SDK Test CA",
  ]);
  writeFileSync(
    serverExtensions,
    "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n",
  );
  openssl([
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    serverKey,
    "-out",
    serverRequest,
    "-subj",
    "/CN=localhost",
  ]);
  openssl([
    "x509",
    "-req",
    "-in",
    serverRequest,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    serverCert,
    "-days",
    "1",
    "-sha256",
    "-extfile",
    serverExtensions,
  ]);
  return { caCert, serverCert, serverKey, ...issueClientCertificate(directory, "client") };
}

function issueClientCertificate(directory: string, name: string) {
  const caCert = join(directory, "ca.crt");
  const caKey = join(directory, "ca.key");
  const clientCert = join(directory, `${name}.crt`);
  const clientKey = join(directory, `${name}.key`);
  const clientRequest = join(directory, `${name}.csr`);
  const clientExtensions = join(directory, `${name}.ext`);
  writeFileSync(
    clientExtensions,
    "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n",
  );
  openssl([
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    clientKey,
    "-out",
    clientRequest,
    "-subj",
    "/CN=sdk-integration",
  ]);
  openssl([
    "x509",
    "-req",
    "-in",
    clientRequest,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAserial",
    join(directory, "ca.srl"),
    "-out",
    clientCert,
    "-days",
    "1",
    "-sha256",
    "-extfile",
    clientExtensions,
  ]);

  return { clientCert, clientKey };
}

function openssl(args: readonly string[]): void {
  execFileSync("openssl", args, { stdio: "ignore" });
}

function localTlsChannelOptions(): Readonly<Record<string, string>> {
  return {
    "grpc.ssl_target_name_override": "localhost",
    "grpc.default_authority": "localhost",
  };
}

function bind(server: Server, credentials: ServerCredentials): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    server.bindAsync("127.0.0.1:0", credentials, (error, port) => {
      if (error) reject(error);
      else resolve(port);
    });
  });
}

function shutdown(server: Server): Promise<void> {
  return new Promise<void>((resolve) => {
    server.tryShutdown((error) => {
      if (error) server.forceShutdown();
      resolve();
    });
  });
}
