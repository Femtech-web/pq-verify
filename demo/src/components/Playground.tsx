import { useConnectModal } from '@rainbow-me/rainbowkit';
import { accountAbi, verifyOnchain, type Authorization } from 'pq-verify';
import { useEffect, useRef, useState } from 'react';
import { BaseError, encodeFunctionData, UserRejectedRequestError, type Hex, type TransactionReceipt } from 'viem';
import { useAccount, useSwitchChain, useWriteContract } from 'wagmi';
import { chain, counterAbi, explorer, playgroundFactory, sponsoredActionsPerAccount } from '../config';
import { simulateExecute, type Outcome } from '../lib/account';
import { factoryAbi } from '../lib/abi';
import { publicClient } from '../lib/client';
import { formatNumber } from '../lib/format';
import { disposableCapacity, DisposableSigner } from '../lib/lms/disposable-signer';
import {
  createAccount,
  prepareIncrement,
  sendIncrement,
  sponsorSender,
  sponsorStatus,
  type PlaygroundAccount,
  type Sender,
  type SponsorStatus,
} from '../lib/playground-flow';
import { ExternalLink } from './ExternalLink';
import { Step } from './Step';
import { TechnicalDetails } from './TechnicalDetails';

interface Signed {
  authorization: Authorization;
  digest: Hex;
  signature: Hex;
  leaf: number;
  next: bigint;
  accepted: boolean;
}

interface Done extends Signed {
  receipt: TransactionReceipt;
}

type Busy = 'key' | 'account' | 'sign' | 'send' | 'cheat';

const message = (e: unknown) =>
  e instanceof BaseError
    ? e.walk(x => x instanceof UserRejectedRequestError)
      ? 'Cancelled in your wallet.'
      : e.shortMessage
    : e instanceof Error
      ? e.message.split('\n')[0]
      : String(e);

/** The visitor's wallet as a Sender, switching it to Sepolia first. */
function useWalletSender(): { sender?: Sender; connect?: () => void } {
  const { isConnected, chainId } = useAccount();
  const { openConnectModal } = useConnectModal();
  const { switchChainAsync } = useSwitchChain();
  const { writeContractAsync } = useWriteContract();
  if (!isConnected || !playgroundFactory) return { connect: openConnectModal };
  const onSepolia = async () => {
    if (chainId !== chain.id) await switchChainAsync({ chainId: chain.id });
  };
  return {
    sender: {
      async create(publicKey) {
        await onSepolia();
        return writeContractAsync({
          address: playgroundFactory!,
          abi: factoryAbi,
          functionName: 'create',
          args: [publicKey],
          chainId: chain.id,
        });
      },
      async execute(a, signature) {
        await onSepolia();
        return writeContractAsync({
          address: a.account,
          abi: accountAbi,
          functionName: 'execute',
          args: [a.target, a.value, a.data, a.callGas, a.nonce, a.deadline, signature],
          chainId: chain.id,
        });
      },
    },
  };
}

export function Playground() {
  const signer = useRef<DisposableSigner>(undefined);
  const [key, setKey] = useState<{ publicKey: Hex; remaining: number }>();
  const [sponsor, setSponsor] = useState<SponsorStatus>();
  const [useWallet, setUseWallet] = useState(false);
  const [created, setCreated] = useState<PlaygroundAccount>();
  const [counter, setCounter] = useState<bigint>();
  const [signed, setSigned] = useState<Signed>();
  const [done, setDone] = useState<Done[]>([]);
  const [cheats, setCheats] = useState<{ replay?: Outcome; changed?: Outcome }>({});
  const [busy, setBusy] = useState<Busy>();
  const [error, setError] = useState<string>();
  const wallet = useWalletSender();

  useEffect(() => {
    void sponsorStatus().then(setSponsor);
  }, []);

  // The key cannot be saved, so warn before the page closes once it controls an account.
  useEffect(() => {
    if (!created) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [created]);

  if (!playgroundFactory) {
    return (
      <section className="panel" aria-labelledby="try-title">
        <h2 id="try-title">Try it yourself</h2>
        <p className="sub">The playground contract is not deployed yet. “See the proof” works now.</p>
      </section>
    );
  }

  const sponsored = Boolean(sponsor?.available) && !useWallet;
  const sender = sponsored ? sponsorSender : wallet.sender;
  const sponsoredLeft = sponsoredActionsPerAccount - done.length;
  const last = done.at(-1);

  async function run(what: Busy, work: () => Promise<void>) {
    setBusy(what);
    setError(undefined);
    try {
      await work();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(undefined);
    }
  }

  const makeKey = () =>
    run('key', async () => {
      // Let the button show its busy state before the (synchronous) key generation.
      await new Promise(done => setTimeout(done, 30));
      signer.current?.destroy();
      signer.current = DisposableSigner.generate();
      setKey({ publicKey: signer.current.publicKey, remaining: signer.current.remaining });
    });

  const makeAccount = () =>
    run('account', async () => {
      if (!sender || !key) return;
      const account = await createAccount(sender, key.publicKey);
      setCreated(account);
      setCounter(0n);
    });

  const sign = () =>
    run('sign', async () => {
      if (!created || !signer.current) return;
      setCheats({});
      const { authorization, digest, next } = await prepareIncrement(created, BigInt(done.length));
      const { signature, leaf } = signer.current.sign(digest);
      setKey({ publicKey: signer.current.publicKey, remaining: signer.current.remaining });
      const accepted = await verifyOnchain(
        publicClient,
        authorization.verifier,
        authorization.publicKey,
        digest,
        signature,
      );
      setSigned({ authorization, digest, signature, leaf, next, accepted });
    });

  const send = () =>
    run('send', async () => {
      if (!sender || !created || !signed) return;
      const receipt = await sendIncrement(sender, created, signed.authorization, signed.signature, signed.next);
      setDone([...done, { ...signed, receipt }]);
      setCounter(signed.next);
      setSigned(undefined);
    });

  const cheat = (kind: 'replay' | 'changed') =>
    run('cheat', async () => {
      if (!last) return;
      // The changed instruction uses the account's next, unused nonce and a live deadline,
      // so the only thing wrong with it is that the signature was made for something else.
      const a =
        kind === 'replay'
          ? last.authorization
          : {
              ...last.authorization,
              data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [999n] }),
              nonce: BigInt(done.length),
              deadline: (await publicClient.getBlock()).timestamp + 600n,
            };
      const outcome = await simulateExecute(a, last.signature);
      setCheats(previous => ({ ...previous, [kind]: outcome }));
    });

  const payment = sponsored ? (
    <p className="sub">
      Free: the demo sponsor pays the testnet gas.{' '}
      <button type="button" className="link-button" onClick={() => setUseWallet(true)}>
        Use my own wallet instead
      </button>
    </p>
  ) : (
    <p className="sub">
      Your wallet pays the Sepolia test gas.
      {sponsor && !sponsor.available && ` (${sponsor.reason ?? 'No sponsor right now.'})`}
      {sponsor?.available && (
        <>
          {' '}
          <button type="button" className="link-button" onClick={() => setUseWallet(false)}>
            Let the sponsor pay
          </button>
        </>
      )}
    </p>
  );

  const payButton = (label: string, action: () => void, what: Busy, disabled = false) =>
    sender ? (
      <button type="button" onClick={action} disabled={disabled || busy !== undefined}>
        {busy === what ? 'Working…' : label}
      </button>
    ) : (
      <button type="button" onClick={wallet.connect}>
        Connect a wallet
      </button>
    );

  return (
    <section className="panel" aria-labelledby="try-title">
      <h2 id="try-title">Try it yourself</h2>
      <p className="sub">
        Make a throwaway post-quantum key, get your own counter on Sepolia, and change it with a signature. Nothing to
        install.
      </p>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <div className="box">
        <h3>1. Make a throwaway post-quantum key</h3>
        <p className="sub">
          Your browser creates a hash-based LMS key that can sign {disposableCapacity} times. It lives only in this tab:
          nothing is saved, and closing or refreshing the page throws it away for good.
        </p>
        {key ? (
          <ol className="checks">
            <Step status="done" title={`Key ready: ${key.remaining} of ${disposableCapacity} one-time signatures left`}>
              <code>{`${key.publicKey.slice(0, 26)}…`}</code> · LMS H5/W4 (RFC 8554)
            </Step>
          </ol>
        ) : (
          <button type="button" onClick={() => void makeKey()} disabled={busy !== undefined}>
            {busy === 'key' ? 'Creating…' : 'Create my key'}
          </button>
        )}
      </div>

      {key && (
        <div className="box">
          <h3>2. Get your own counter on Sepolia</h3>
          {created ? (
            <>
              <div className="counter-card counter-card-small">
                <p className="label">Your counter</p>
                <output className="counter" aria-live="polite">
                  {counter === undefined ? '…' : formatNumber(counter)}
                </output>
                <p className="sub">
                  <ExternalLink href={explorer('address', created.account)}>Your account</ExternalLink>
                  {' · '}
                  <ExternalLink href={explorer('address', created.counter)}>Your counter</ExternalLink>
                  {' · '}
                  <ExternalLink href={explorer('tx', created.transactionHash)}>Created</ExternalLink>
                </p>
              </div>
            </>
          ) : (
            <>
              <p className="sub">
                A standard PQ-Verify account that obeys only your key, plus a counter that only that account can change.
              </p>
              {payment}
              {payButton('Create my account', () => void makeAccount(), 'account')}
              {busy === 'account' && <p className="sub">Waiting for Sepolia to include it (about 15 seconds)…</p>}
            </>
          )}
        </div>
      )}

      {last && !signed && (
        <>
          <div className="result result-ok" aria-live="polite">
            <p>
              Done: your counter is {formatNumber(last.next)}, changed by a post-quantum signature in block{' '}
              {formatNumber(last.receipt.blockNumber)} ({formatNumber(last.receipt.gasUsed)} gas).{' '}
              <ExternalLink href={explorer('tx', last.receipt.transactionHash)}>View transaction</ExternalLink>
            </p>
          </div>

          <div className="box">
            <h3>Try to cheat</h3>
            <p className="sub">Each check is a dry run against Sepolia: the contract’s real answer, nothing sent.</p>
            <div className="row">
              <button type="button" onClick={() => void cheat('replay')} disabled={busy !== undefined}>
                Send it again
              </button>
              <button type="button" onClick={() => void cheat('changed')} disabled={busy !== undefined}>
                Change it to 999
              </button>
            </div>
            <ol className="checks" aria-live="polite">
              {cheats.replay && (
                <Step status={cheats.replay.ok ? 'failed' : 'refused'} title="Same instruction again">
                  {cheats.replay.ok ? 'Unexpectedly accepted.' : `Rejected: ${cheats.replay.explanation}`}
                </Step>
              )}
              {cheats.changed && (
                <Step
                  status={cheats.changed.ok ? 'failed' : 'refused'}
                  title="Same signature on a new instruction: set it to 999"
                >
                  {cheats.changed.ok ? 'Unexpectedly accepted.' : `Rejected: ${cheats.changed.explanation}`}
                </Step>
              )}
            </ol>
          </div>
        </>
      )}

      {created && counter !== undefined && (
        <div className="box">
          <h3>
            {last ? 'Again? Sign: set my counter to ' : '3. Sign: set my counter to '}
            {formatNumber((last?.next ?? 0n) + 1n)}
          </h3>
          {signed ? (
            <ol className="checks">
              <Step status="done" title={`Signed with one-time signature #${signed.leaf + 1} of ${disposableCapacity}`}>
                Signed in this tab. The page never sends your key anywhere.
              </Step>
              <Step
                status={signed.accepted ? 'done' : 'failed'}
                title={signed.accepted ? 'The verifier contract accepts it' : 'The verifier contract rejected it'}
              />
            </ol>
          ) : (
            <>
              <p className="sub">The signature covers this exact instruction, your account, Sepolia and a deadline.</p>
              <button
                type="button"
                onClick={() => void sign()}
                disabled={busy !== undefined || !key?.remaining || (sponsored && sponsoredLeft <= 0)}
              >
                {busy === 'sign' ? 'Signing…' : 'Sign'}
              </button>
              {sponsored && sponsoredLeft <= 0 && (
                <p className="sub">
                  This account used its {sponsoredActionsPerAccount} sponsored actions. Use your own wallet to continue.
                </p>
              )}
            </>
          )}
        </div>
      )}

      {signed?.accepted && (
        <div className="box">
          <h3>{last ? 'Send it' : '4. Send it'}</h3>
          <p className="sub">
            {sponsored
              ? `The sponsor relays it (${sponsoredLeft} of ${sponsoredActionsPerAccount} free actions left). It cannot change what you signed.`
              : 'Your wallet relays it and pays the gas. It cannot change what you signed.'}
          </p>
          {payButton('Send', () => void send(), 'send')}
          {busy === 'send' && <p className="sub">Waiting for Sepolia…</p>}
        </div>
      )}

      {(signed ?? last) && (
        <TechnicalDetails
          authorization={(signed ?? last)!.authorization}
          signature={(signed ?? last)!.signature}
          digest={(signed ?? last)!.digest}
        />
      )}

      <p className="sub fineprint">
        Demo only. The browser key is not secure key storage: any script on this page could read it, and it is meant for
        testnet play, never for anything of value.
      </p>
    </section>
  );
}
