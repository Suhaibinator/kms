import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { ChannelCredentials } from "@grpc/grpc-js";
import { ConfigError } from "./errors.js";
import { tlsCredentials } from "./transport.js";

export function tlsFromFiles(caFile: string): ChannelCredentials {
  return tlsCredentials(readFileSync(caFile));
}

interface ReloadOptions {
  readonly reloadIntervalMs: number;
  /** Require this KMS client name even on the first connection. */
  readonly expectedIdentity?: string;
}

/** Each KmsClient owns its own refresh loop and channels. */
export interface ReloadingMtlsCredentials extends ReloadOptions {
  readonly clientCertFile: string;
  readonly clientKeyFile: string;
  readonly caFile: string;
}

export function mtlsFromFiles(
  clientCertFile: string,
  clientKeyFile: string,
  caFile: string,
): ChannelCredentials;
/** Poll for renewed workload credentials and move existing watches to verified channels. */
export function mtlsFromFiles(
  clientCertFile: string,
  clientKeyFile: string,
  caFile: string,
  options: ReloadOptions,
): ReloadingMtlsCredentials;
export function mtlsFromFiles(
  clientCertFile: string,
  clientKeyFile: string,
  caFile: string,
  options?: ReloadOptions,
): ChannelCredentials | ReloadingMtlsCredentials {
  if (options !== undefined) {
    // Resolve relative paths once, but keep the symlink paths themselves.
    return Object.freeze({
      clientCertFile: resolve(clientCertFile),
      clientKeyFile: resolve(clientKeyFile),
      caFile: resolve(caFile),
      reloadIntervalMs: reloadInterval(options.reloadIntervalMs),
      ...(options.expectedIdentity !== undefined
        ? { expectedIdentity: options.expectedIdentity }
        : {}),
    });
  }
  return tlsCredentials(
    readFileSync(caFile),
    readFileSync(clientCertFile),
    readFileSync(clientKeyFile),
  );
}

export function reloadInterval(ms: number): number {
  if (!Number.isInteger(ms) || ms <= 0 || ms > 2_147_483_647) {
    throw new ConfigError("reloadIntervalMs must be a positive integer within the timer range");
  }
  return ms;
}

export function tlsFromBytes(
  ca: Uint8Array,
  clientCert?: Uint8Array,
  clientKey?: Uint8Array,
): ChannelCredentials {
  return tlsCredentials(ca, clientCert, clientKey);
}
