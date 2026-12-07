import { ConnectButton } from '@rainbow-me/rainbowkit';
import { useState } from 'react';
import { ExternalLink } from './components/ExternalLink';
import { LiveCounter } from './components/LiveCounter';
import { RecordedProof } from './components/RecordedProof';
import { SubmitAuthorization } from './components/SubmitAuthorization';
import { deployed, links } from './config';
import { useLiveState } from './hooks/useLiveState';

type Mode = 'proof' | 'live';

export function App() {
  const live = useLiveState();
  const [mode, setMode] = useState<Mode>('proof');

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
          A smart contract on Ethereum Sepolia checks a hash-based LMS signature before it acts. No valid signature, no
          change.
        </p>
      </header>

      {deployed ? (
        <main>
          <LiveCounter
            state={live.state}
            error={live.error}
            loading={live.loading}
            onRefresh={() => void live.refresh()}
          />

          <div className="switch" role="group" aria-label="Choose a demo">
            <button type="button" aria-pressed={mode === 'proof'} onClick={() => setMode('proof')}>
              See the proof
            </button>
            <button type="button" aria-pressed={mode === 'live'} onClick={() => setMode('live')}>
              Try it live
            </button>
          </div>

          {mode === 'proof' ? (
            <RecordedProof />
          ) : (
            <SubmitAuthorization live={live.state} onConfirmed={() => void live.refresh()} />
          )}
        </main>
      ) : (
        <main>
          <section className="counter-card">
            <p className="label">Not deployed yet</p>
            <p className="sub">
              The current contracts are not on Sepolia yet. The previous deployment used an earlier version of the
              account and is no longer shown here.
            </p>
          </section>
        </main>
      )}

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
