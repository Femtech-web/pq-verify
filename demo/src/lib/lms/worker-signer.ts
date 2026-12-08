import type { Hex } from 'viem';
import type { Ask, Reply } from './signer-protocol';

type Ok = Extract<Reply, { ok: true }>;

/**
 * Page-side handle to the signer worker. Educational and disposable: see DisposableSigner.
 * Terminating the worker (or closing the tab) loses the key for good.
 */
export class WorkerSigner {
  #worker = new Worker(new URL('./signer.worker.ts', import.meta.url), { type: 'module' });
  #next = 0;
  #waiting = new Map<number, (reply: Reply) => void>();

  constructor() {
    this.#worker.onmessage = (event: MessageEvent<Reply>) => {
      this.#waiting.get(event.data.id)?.(event.data);
      this.#waiting.delete(event.data.id);
    };
  }

  #ask(request: Ask): Promise<Ok> {
    const id = this.#next++;
    return new Promise((resolve, reject) => {
      this.#waiting.set(id, reply => (reply.ok ? resolve(reply) : reject(new Error(reply.message))));
      this.#worker.postMessage({ ...request, id });
    });
  }

  async generate() {
    const { publicKey, remaining, capacity } = await this.#ask({ type: 'generate' });
    return { publicKey: publicKey!, remaining, capacity };
  }

  async sign(digest: Hex) {
    const { signature, leaf, remaining } = await this.#ask({ type: 'sign', digest });
    return { signature: signature!, leaf: leaf!, remaining };
  }

  /** Overwrites the key in the worker, then stops the worker. */
  async destroy() {
    await this.#ask({ type: 'destroy' }).catch(() => undefined);
    this.#worker.terminate();
  }
}
