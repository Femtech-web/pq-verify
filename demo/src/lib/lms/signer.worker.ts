// The throwaway key lives only in this worker. The page can ask for a public key or a
// signature over a digest; the seed never leaves, and nothing is stored.
import { createHandler, type Request } from './signer-protocol';

const handle = createHandler();
self.onmessage = (event: MessageEvent<Request>) => self.postMessage(handle(event.data));
