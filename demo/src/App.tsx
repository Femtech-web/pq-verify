import { ConnectButton } from '@rainbow-me/rainbowkit';
import { useState } from 'react';
import { ExternalLink } from './components/ExternalLink';
import { LiveCounter } from './components/LiveCounter';
import { Playground } from './components/Playground';
import { RecordedProof } from './components/RecordedProof';
import { SignatureFamilies } from './components/SignatureFamilies';
import { SubmitAuthorization } from './components/SubmitAuthorization';
import { deployed, links } from './config';
import { useLiveState } from './hooks/useLiveState';

type Mode = 'try' | 'proof' | 'families';

export function App() {
  const live = useLiveState();
  const [mode, setMode] = useState<Mode>('try');

  return (
    <>
      <nav className="topbar" aria-label="Wallet">
        <span className="brand">PQ-Verify</span>
        <ConnectButton showBalance={false} chainStatus="icon" accountStatus="address" />
      </nav>
      <header>
        <p className="tag">Experimental · Unaudited · Sepolia testnet</p>
        <h1>This counter only changes with a post‑quantum signature.</h1>
        <p className="intro">
          A smart contract on Ethereum Sepolia checks a post-quantum signature before it acts: hash-based LMS, lattice
          ML-DSA-44, or a composite of ECDSA and ML-DSA-44. No valid signature, no change.
        </p>
      </header>

      <main>
        <div className="switch" role="group" aria-label="Choose a demo">
          <button type="button" aria-pressed={mode === 'try'} onClick={() => setMode('try')}>
            Try it yourself
          </button>
          <button type="button" aria-pressed={mode === 'proof'} onClick={() => setMode('proof')}>
            See the proof
          </button>
          <button type="button" aria-pressed={mode === 'families'} onClick={() => setMode('families')}>
            ML-DSA &amp; composite
          </button>
        </div>

        {/* Stays mounted while hidden: its throwaway key exists only in this component's memory. */}
        <div hidden={mode !== 'try'}>
          <Playground />
        </div>

        {mode === 'proof' &&
          (deployed ? (
            <>
              <LiveCounter
                state={live.state}
                error={live.error}
                loading={live.loading}
                onRefresh={() => void live.refresh()}
              />
              <RecordedProof />
              <details className="details developers">
                <summary>For developers: sign with the command-line signer</summary>
                <SubmitAuthorization live={live.state} onConfirmed={() => void live.refresh()} />
              </details>
            </>
          ) : (
            <section className="counter-card">
              <p className="label">Not deployed yet</p>
              <p className="sub">The current contracts are not on Sepolia yet.</p>
            </section>
          ))}

        {mode === 'families' && <SignatureFamilies />}
      </main>

      <footer>
        <p>
          Not audited. The signature check happens inside the app; Ethereum transactions themselves are still signed
          with ECDSA.
        </p>
        <nav aria-label="Project links">
          <ExternalLink href={links.sdk}>SDK</ExternalLink>
          <ExternalLink href={links.contracts}>Contracts</ExternalLink>
          <ExternalLink href={links.evidence}>Evidence</ExternalLink>
          <ExternalLink href={links.security}>Security</ExternalLink>
        </nav>
      </footer>
    </>
  );
}
