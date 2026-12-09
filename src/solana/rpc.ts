export class RpcError extends Error {
  constructor(
    message: string,
    readonly code?: number,
    readonly httpStatus?: number,
  ) {
    super(message);
    this.name = "RpcError";
  }
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Minimal JSON-RPC client with a timeout and a short retry on rate limits. */
export async function rpc<T>(url: string, method: string, params: unknown[] = [], opts: { timeoutMs?: number; retries?: number } = {}): Promise<T> {
  const { timeoutMs = 15_000, retries = 2 } = opts;
  for (let attempt = 0; ; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: controller.signal,
      });
      if (res.status === 429 && attempt < retries) {
        await sleep(400 * (attempt + 1));
        continue;
      }
      if (!res.ok) throw new RpcError(`${method} failed (HTTP ${res.status})`, undefined, res.status);
      const body = (await res.json()) as { result?: T; error?: { code: number; message: string } };
      if (body.error) throw new RpcError(body.error.message || `${method} failed`, body.error.code);
      return body.result as T;
    } catch (error) {
      if (error instanceof RpcError) throw error;
      if ((error as Error).name === "AbortError") {
        if (attempt < retries) continue;
        throw new RpcError(`${method} timed out`);
      }
      if (attempt < retries) {
        await sleep(300 * (attempt + 1));
        continue;
      }
      throw new RpcError(`${method} failed: ${(error as Error).message}`);
    } finally {
      clearTimeout(timer);
    }
  }
}

/** Run `fn` over `items` with at most `limit` in flight. */
export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index], index);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}
