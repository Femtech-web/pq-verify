import { authorizationDigest, verifyOnchain, type Authorization } from 'pq-verify';
import { useState } from 'react';
import { encodeFunctionData, type Hex } from 'viem';
import { counterAbi } from '../config';
import { publicClient } from '../lib/client';

interface Props {
  authorization: Authorization;
  signature: Hex;
  signedNumber: bigint;
}

type Verdict = { valid: boolean; number: bigint } | { error: string };

/**
 * Asks the deployed verifier, via eth_call, whether the original signature still
 * verifies once the instruction is changed. Nothing is signed or sent.
 */
export function TamperCheck({ authorization, signature, signedNumber }: Props) {
  const [value, setValue] = useState(String(signedNumber + 1n));
  const [verdict, setVerdict] = useState<Verdict>();
  const [checking, setChecking] = useState(false);

  async function check() {
    setChecking(true);
    setVerdict(undefined);
    try {
      if (!/^\d{1,30}$/.test(value)) throw new Error('Enter a whole number.');
      const number = BigInt(value);
      const changed = {
        ...authorization,
        data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [number] }),
      };
      const valid = await verifyOnchain(
        publicClient,
        changed.verifier,
        changed.publicKey,
        authorizationDigest(changed),
        signature,
      );
      setVerdict({ valid, number });
    } catch (e) {
      setVerdict({ error: e instanceof Error ? e.message.split('\n')[0] : String(e) });
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="box">
      <h3>Try to cheat</h3>
      <p className="sub">Reuse the same signature for a different number.</p>
      <form
        className="row"
        onSubmit={event => {
          event.preventDefault();
          void check();
        }}
      >
        <label htmlFor="tamper-number">Set the counter to</label>
        <input id="tamper-number" inputMode="numeric" value={value} onChange={e => setValue(e.target.value.trim())} />
        <button type="submit" disabled={checking}>
          {checking ? 'Checking…' : 'Check'}
        </button>
      </form>
      <div aria-live="polite">
        {verdict && 'error' in verdict && <p className="error">{verdict.error}</p>}
        {verdict && !('error' in verdict) && (
          <p className={verdict.valid ? 'result' : 'result result-blocked'}>
            {verdict.valid
              ? `Accepted: ${verdict.number} is the number that was actually signed.`
              : `Rejected. The signature only covers ${signedNumber}, so ${verdict.number} cannot use it.`}
          </p>
        )}
      </div>
    </div>
  );
}
