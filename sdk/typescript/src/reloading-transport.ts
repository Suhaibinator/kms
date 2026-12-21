import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { ChannelOptions } from "@grpc/grpc-js";
import { awaitCaller } from "./caller.js";
import { ConfigError, KmsError } from "./errors.js";
import { AdminServiceService, type WhoAmIResponse } from "./generated/kms.js";
import { type ReloadingMtlsCredentials, reloadInterval } from "./tls.js";
import {
  type BidiMethod,
  type DuplexRpc,
  GrpcTransport,
  type TransportCallOptions,
  tlsCredentials,
  type UnaryMethod,
} from "./transport.js";

interface Generation {
  readonly transport: GrpcTransport;
  readonly identity: WhoAmIResponse;
  readonly digest: string;
  readonly expiresAt: number;
  readonly streams: AbortController;
  warned: boolean;
  calls: number;
}

interface ReloadOptions {
  readonly endpoint: string;
  readonly files: ReloadingMtlsCredentials;
  readonly channelOptions: ChannelOptions | undefined;
  readonly timeoutMs: number;
  readonly logger: { warn(message: string): void };
  readonly signal: AbortSignal;
  readonly onRenewal: () => void;
}

/**
 * All application RPCs share one authenticated generation. The transport
 * never replays a unary call. The two stream owners already know how to
 * reconnect using their own revision and session state.
 */
export class ReloadingTransport {
  readonly #options: ReloadOptions;
  readonly #files: ReloadingMtlsCredentials;
  readonly #channelOptions: ChannelOptions;
  readonly #signal: AbortSignal;
  #active: Generation | undefined;
  #timer: NodeJS.Timeout | undefined;
  #expiryTimer: NodeJS.Timeout | undefined;
  #poll: Promise<void>;
  #failed = false;

  constructor(options: ReloadOptions) {
    const { files, channelOptions, signal } = options;
    this.#options = options;
    this.#files = { ...files, reloadIntervalMs: reloadInterval(files.reloadIntervalMs) };
    if (files.expectedIdentity !== undefined && !files.expectedIdentity.trim()) {
      throw new ConfigError("expectedIdentity must be a non-empty KMS client name");
    }
    if (channelOptions?.channelOverride || channelOptions?.channelFactoryOverride) {
      throw new ConfigError("Reloading mTLS requires SDK-owned gRPC channels");
    }
    // A probe must always establish a new TLS connection, even when the
    // endpoint, authority and issuing CA have not changed.
    this.#channelOptions = { ...channelOptions, "grpc.use_local_subchannel_pool": 1 };
    this.#signal = signal;
    this.#poll = this.#refresh();
  }

  async unary<Request, Response>(
    method: UnaryMethod<Request, Response>,
    request: Request,
    options: TransportCallOptions = {},
  ): Promise<Response> {
    if (!this.#active) await awaitCaller(this.#poll, options, "mTLS startup");
    const current = this.#current();
    current.calls++;
    try {
      return await current.transport.unary(method, request, options);
    } finally {
      current.calls--;
      if (current !== this.#active && current.calls === 0) current.transport.close();
    }
  }

  async bidi<Request, Response>(
    method: BidiMethod<Request, Response>,
    options: TransportCallOptions = {},
  ): Promise<DuplexRpc<Request, Response>> {
    if (!this.#active) await awaitCaller(this.#poll, options, "mTLS startup");
    const current = this.#current();
    const signal = options.signal
      ? AbortSignal.any([current.streams.signal, options.signal])
      : current.streams.signal;
    signal.throwIfAborted();
    return current.transport.bidi(method, { ...options, signal });
  }

  // KmsClient aborts its root signal before awaiting close. The same signal
  // cancels in-flight unary calls, file reads and candidate probes.
  async close(): Promise<void> {
    clearTimeout(this.#timer);
    clearTimeout(this.#expiryTimer);
    this.#active?.transport.close();
    await this.#poll;
  }

  #current(): Generation {
    this.#signal.throwIfAborted();
    if (!this.#active || this.#active.expiresAt <= Date.now()) {
      throw new KmsError("unavailable", "No verified KMS mTLS certificate is currently available");
    }
    return this.#active;
  }

  async #refresh(): Promise<void> {
    try {
      await this.#inspect();
      this.#failed = false;
    } catch {
      if (!this.#signal.aborted && !this.#failed) {
        this.#options.logger.warn(
          "KMS mTLS reload failed. Retrying with the last verified channel unchanged.",
        );
      }
      this.#failed = true;
    }
    if (this.#signal.aborted) return;
    // Schedule after completion to prevent overlapping probes or outdated
    // results racing a newer publication. Polling follows projected symlinks.
    this.#timer = setTimeout(() => {
      this.#poll = this.#refresh();
    }, this.#files.reloadIntervalMs);
    this.#timer.unref();
  }

  // Keep expiry independent of slow probes and the polling interval. Node
  // timers cannot represent delays longer than about 25 days in one step.
  #monitorExpiry(current: Generation): void {
    clearTimeout(this.#expiryTimer);
    const remaining = current.expiresAt - Date.now();
    if (remaining <= 0) {
      current.streams.abort();
      return;
    }
    const warningWindow = 15 * 60_000;
    if (!current.warned && remaining <= warningWindow) {
      current.warned = true;
      this.#options.logger.warn(
        "KMS mTLS certificate expires within 15 minutes. Check workload renewal.",
      );
    }
    if (this.#signal.aborted) return;
    const delay = current.warned ? remaining : remaining - warningWindow;
    this.#expiryTimer = setTimeout(
      () => this.#monitorExpiry(current),
      Math.min(delay, 2_147_483_647),
    );
    this.#expiryTimer.unref();
  }

  async #readFiles() {
    const { caFile, clientCertFile, clientKeyFile } = this.#files;
    const options = { signal: this.#signal };
    const [ca, cert] = await Promise.all([
      readFile(caFile, options),
      readFile(clientCertFile, options),
    ]);
    const key = await readFile(clientKeyFile, options);
    const hash = createHash("sha256");
    for (const file of [ca, cert, key]) hash.update(`${file.length}:`).update(file);
    return { ca, cert, key, digest: hash.digest("hex") };
  }

  async #inspect(): Promise<void> {
    const { ca, cert, key, digest } = await this.#readFiles();
    let candidate: GrpcTransport | undefined;
    try {
      const previous = this.#active;
      if (previous?.digest === digest) return;
      const leaf = new X509Certificate(cert);
      const expiresAt = Date.parse(leaf.validTo);
      if (
        !ca.length ||
        !(Date.parse(leaf.validFrom) <= Date.now() && Date.now() < expiresAt) ||
        !leaf.checkPrivateKey(createPrivateKey(key))
      ) {
        throw new Error("Invalid mTLS files");
      }
      this.#signal.throwIfAborted();
      candidate = new GrpcTransport({
        endpoint: this.#options.endpoint,
        credentials: tlsCredentials(ca, cert, key),
        channelOptions: this.#channelOptions,
      });
      // tlsCredentials copied the key into the channel credentials.
      key.fill(0);
      const identity = await candidate.unary(
        AdminServiceService.whoAmI,
        {},
        {
          deadline: new Date(Date.now() + this.#options.timeoutMs),
          signal: this.#signal,
        },
      );
      // A second projection can land while WhoAmI is in flight. Discard
      // the first connection if it no longer matches the mounted files.
      const latest = await this.#readFiles();
      latest.key.fill(0);
      this.#signal.throwIfAborted();
      if (
        latest.digest !== digest ||
        Date.now() >= expiresAt ||
        !identity.name ||
        (this.#files.expectedIdentity !== undefined &&
          identity.name !== this.#files.expectedIdentity) ||
        identity.kind !== "client" ||
        identity.authMethod !== "mtls" ||
        (previous &&
          (identity.name !== previous.identity.name ||
            identity.namespace?.env !== previous.identity.namespace?.env ||
            identity.namespace?.app !== previous.identity.namespace?.app))
      ) {
        throw new Error("KMS mTLS identity check failed");
      }
      this.#active = {
        transport: candidate,
        digest,
        expiresAt,
        identity,
        streams: new AbortController(),
        calls: 0,
        warned: false,
      };
      candidate = undefined;
      if (previous) this.#options.onRenewal();
      previous?.streams.abort();
      if (previous && previous.calls === 0) previous.transport.close();
      this.#monitorExpiry(this.#active);
    } finally {
      key.fill(0);
      candidate?.close();
    }
  }
}
