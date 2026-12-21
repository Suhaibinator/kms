import type { CallOptions } from "./client.js";
import { KmsError } from "./errors.js";

/** Bound a single caller's wait without cancelling shared, client-owned work. */
export function awaitCaller<T>(
  promise: Promise<T>,
  options: CallOptions,
  operation: string,
): Promise<T> {
  try {
    assertCallerActive(options, operation);
  } catch (error) {
    return Promise.reject(error);
  }
  const signal = options.signal;
  const deadlineMs = options.deadline?.getTime();
  const hasDeadline = deadlineMs !== undefined && Number.isFinite(deadlineMs);
  if (signal === undefined && !hasDeadline) return promise;

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = (): void => {
      if (timer !== undefined) clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    };
    const succeed = (value: T): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };
    const fail = (error: unknown): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const abort = (): void => {
      fail(signal?.reason ?? new DOMException("Aborted", "AbortError"));
    };

    signal?.addEventListener("abort", abort, { once: true });
    if (hasDeadline) {
      timer = setTimeout(
        () => fail(new KmsError("deadline_exceeded", `KMS ${operation} deadline exceeded`)),
        Math.max(0, (deadlineMs as number) - Date.now()),
      );
    }
    void promise.then(succeed, fail);
    if (signal?.aborted) abort();
  });
}

export function assertCallerActive(options: CallOptions, operation: string): void {
  if (options.signal?.aborted) {
    throw options.signal.reason ?? new DOMException("Aborted", "AbortError");
  }
  const deadlineMs = options.deadline?.getTime();
  if (deadlineMs !== undefined && Number.isFinite(deadlineMs) && deadlineMs <= Date.now()) {
    throw new KmsError("deadline_exceeded", `KMS ${operation} deadline exceeded`);
  }
}
