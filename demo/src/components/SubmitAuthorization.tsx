import { useConnectModal } from '@rainbow-me/rainbowkit';
import { accountAbi, assertAuthorizationCurrent, AuthorizationStateError, verifyOnchain } from 'pq-verify';
import { useState } from 'react';
import { BaseError, UserRejectedRequestError, type Hex, type TransactionReceipt } from 'viem';
import { useAccount, useSwitchChain, useWriteContract } from 'wagmi';
import { deployment, explorer } from '../config';
import type { LiveState } from '../hooks/useLiveState';
import { simulateExecute, type Outcome } from '../lib/account';
import { publicClient } from '../lib/client';
import { formatNumber } from '../lib/format';
import { parsePayload, PayloadError, type SignedPayload } from '../lib/payload';
import { ExternalLink } from './ExternalLink';
import { Step, type StepStatus } from './Step';
import { TamperCheck } from './TamperCheck';
import { TechnicalDetails } from './TechnicalDetails';

interface Props {
  live?: LiveState;
  onConfirmed: () => void;
}

interface Checks {
  payload: SignedPayload;
  stale?: string;
  signatureValid?: boolean;
  simulation?: Outcome;
}

type Submission =
  | { stage: 'idle' }
  | { stage: 'wallet' }
  | { stage: 'submitted'; hash: Hex }
  | { stage: 'confirmed'; receipt: TransactionReceipt; replay?: Outcome }
  | { stage: 'error'; message: string; hash?: Hex };

const message = (e: unknown) =>
  e instanceof BaseError ? e.shortMessage : e instanceof Error ? e.message.split('\n')[0] : String(e);

function staleReason(e: unknown): string {
  if (!(e instanceof AuthorizationStateError)) throw e;
  return {
    NONCE_CHANGED: 'Already used, or another instruction went first. Sign a new one.',
    SIGNER_CHANGED: 'The account’s key changed after this was signed.',
    EXPIRED: 'Expired. Sign a new one.',
    CHAIN_MISMATCH: 'Signed for another network.',
    VALUE_LIMIT: 'Asks for more ETH than the account allows.',
  }[e.code];
}

const status = (ok?: boolean): StepStatus => (ok === undefined ? 'pending' : ok ? 'done' : 'failed');

export function SubmitAuthorization({ live, onConfirmed }: Props) {
  const [text, setText] = useState('');
  const [checks, setChecks] = useState<Checks>();
  const [problem, setProblem] = useState<string>();
  const [checking, setChecking] = useState(false);
  const [submission, setSubmission] = useState<Submission>({ stage: 'idle' });
  const { isConnected, chainId } = useAccount();
  const { openConnectModal } = useConnectModal();
  const { switchChainAsync } = useSwitchChain();
  const { writeContractAsync } = useWriteContract();

  async function check() {
    setChecking(true);
    setProblem(undefined);
    setChecks(undefined);
    setSubmission({ stage: 'idle' });
    try {
      const payload = parsePayload(text, {
        chainId: deployment.chain.id,
        account: deployment.account,
        counter: deployment.counter,
      });
      setChecks({ payload });
      const a = payload.authorization;
      let stale: string | undefined;
      try {
        await assertAuthorizationCurrent(publicClient, a);
      } catch (e) {
        stale = staleReason(e);
      }
      const [signatureValid, simulation] = await Promise.all([
        verifyOnchain(publicClient, a.verifier, a.publicKey, payload.digest, payload.signature),
        simulateExecute(a, payload.signature),
      ]);
      setChecks({ payload, stale, signatureValid, simulation });
    } catch (e) {
      setProblem(e instanceof PayloadError ? e.message : message(e));
    } finally {
      setChecking(false);
    }
  }

  async function submit() {
    if (!checks) return;
    const { authorization: a, signature } = checks.payload;
    setSubmission({ stage: 'wallet' });
    let hash: Hex | undefined;
    try {
      if (chainId !== deployment.chain.id) await switchChainAsync({ chainId: deployment.chain.id });
      hash = await writeContractAsync({
        address: a.account,
        abi: accountAbi,
        functionName: 'execute',
        args: [a.target, a.value, a.data, a.nonce, a.deadline, signature],
        chainId: deployment.chain.id,
      });
      setSubmission({ stage: 'submitted', hash });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      if (receipt.status !== 'success') {
        setSubmission({ stage: 'error', hash, message: 'The transaction reverted. Nothing changed.' });
        return;
      }
      setSubmission({ stage: 'confirmed', receipt });
      onConfirmed();
      const replay = await simulateExecute(a, signature);
      setSubmission({ stage: 'confirmed', receipt, replay });
    } catch (e) {
      const text =
        e instanceof BaseError && e.walk(x => x instanceof UserRejectedRequestError)
          ? 'Cancelled in your wallet.'
          : message(e);
      setSubmission({ stage: 'error', message: text, hash });
    }
  }

  const done = checks?.signatureValid !== undefined;
  const ready = done && checks.signatureValid && checks.simulation?.ok && !checks.stale;
  const busy = ['wallet', 'submitted', 'confirmed'].includes(submission.stage);

  return (
    <section className="panel" aria-labelledby="live-title">
      <h2 id="live-title">Increment the counter</h2>
      <p className="sub">
        You need an instruction signed with this account’s LMS key. Signing happens on the key holder’s computer; this
        page never sees the key.
      </p>

      <div className="box">
        <h3>1. Get a signed instruction</h3>
        <p className="sub">{live ? `Next: set the counter to ${live.counter + 1n}.` : 'Reading the counter…'}</p>
        <details className="howto">
          <summary>How to create one</summary>
          <pre>
            <code>{`cd demo
PQ_LMS_BIN=../signer/pq-lms \\
PQ_LMS_KEY_DIR=/path/to/account/key \\
npm run sign-increment > authorization.json`}</code>
          </pre>
          <p className="sub">
            Uses one one-time leaf of the key. The file holds no secret and expires after 15 minutes.
          </p>
        </details>
      </div>

      <form
        className="box"
        onSubmit={event => {
          event.preventDefault();
          void check();
        }}
      >
        <h3>
          <label htmlFor="payload">2. Paste it</label>
        </h3>
        <textarea
          id="payload"
          rows={4}
          spellCheck={false}
          value={text}
          onChange={e => setText(e.target.value)}
          placeholder="Contents of authorization.json"
        />
        <button type="submit" disabled={!text.trim() || checking}>
          {checking ? 'Checking…' : 'Check'}
        </button>
        {problem && (
          <p className="error" role="alert">
            {problem}
          </p>
        )}
        {checks && (
          <ol className="checks" aria-live="polite">
            <Step status="done" title={`Sets the counter to ${checks.payload.newNumber}`} />
            <Step status={!done ? 'pending' : checks.stale ? 'failed' : 'done'} title="Up to date with the account">
              {checks.stale}
            </Step>
            <Step status={status(checks.signatureValid)} title="Signature valid" />
            <Step status={status(checks.simulation?.ok)} title="Dry run succeeds">
              {checks.simulation && !checks.simulation.ok && checks.simulation.explanation}
            </Step>
          </ol>
        )}
      </form>

      {ready && (
        <div className="box">
          <h3>3. Send it</h3>
          <p className="sub">Your wallet pays the Sepolia gas (about 0.5M) but cannot change the instruction.</p>
          {isConnected ? (
            <button type="button" onClick={() => void submit()} disabled={busy}>
              {
                {
                  idle: 'Send with my wallet',
                  wallet: 'Confirm in your wallet…',
                  submitted: 'Waiting for a block…',
                  confirmed: 'Sent',
                  error: 'Try again',
                }[submission.stage]
              }
            </button>
          ) : (
            <button type="button" onClick={openConnectModal}>
              Connect a wallet
            </button>
          )}
          <Progress submission={submission} />
        </div>
      )}

      {submission.stage === 'confirmed' && checks && (
        <TamperCheck
          authorization={checks.payload.authorization}
          signature={checks.payload.signature}
          signedNumber={checks.payload.newNumber}
        />
      )}
      {checks && (
        <TechnicalDetails
          authorization={checks.payload.authorization}
          signature={checks.payload.signature}
          digest={checks.payload.digest}
        />
      )}
    </section>
  );
}

function Progress({ submission }: { submission: Submission }) {
  switch (submission.stage) {
    case 'idle':
    case 'wallet':
      return null;
    case 'submitted':
      return (
        <p className="result" aria-live="polite">
          Sent. <ExternalLink href={explorer('tx', submission.hash)}>View transaction</ExternalLink>
        </p>
      );
    case 'error':
      return (
        <p className="error" role="alert">
          {submission.message}{' '}
          {submission.hash && <ExternalLink href={explorer('tx', submission.hash)}>View transaction</ExternalLink>}
        </p>
      );
    case 'confirmed':
      return (
        <div className="result result-ok" aria-live="polite">
          <p>
            Done. The counter changed in block {formatNumber(submission.receipt.blockNumber)} (
            {formatNumber(submission.receipt.gasUsed)} gas).{' '}
            <ExternalLink href={explorer('tx', submission.receipt.transactionHash)}>View transaction</ExternalLink>
          </p>
          {submission.replay && !submission.replay.ok && (
            <p>Sending the same instruction again would be rejected ({submission.replay.error}).</p>
          )}
        </div>
      );
  }
}
