import type { LiveState } from '../hooks/useLiveState';
import { formatNumber } from '../lib/format';

interface Props {
  state?: LiveState;
  error?: string;
  loading: boolean;
  onRefresh: () => void;
}

export function LiveCounter({ state, error, loading, onRefresh }: Props) {
  return (
    <section className="counter-card" aria-labelledby="counter-label" aria-busy={loading}>
      <p id="counter-label" className="label">
        Counter value on Sepolia
      </p>
      <output className="counter" aria-live="polite">
        {state ? formatNumber(state.counter) : '…'}
      </output>
      {error ? (
        <p className="error" role="alert">
          Could not read Sepolia: {error}
        </p>
      ) : (
        <button type="button" className="link-button" onClick={onRefresh} disabled={loading}>
          {loading ? 'Reading…' : 'Refresh'}
        </button>
      )}
    </section>
  );
}
