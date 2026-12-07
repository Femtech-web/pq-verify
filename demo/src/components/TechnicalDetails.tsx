import { accountAbi, inspectLmsKey, type Authorization } from 'pq-verify';
import { encodeFunctionData, type Hex } from 'viem';
import { deployment, explorer } from '../config';
import { byteLength, formatNumber, leafIndex, schemeName } from '../lib/format';
import { ExternalLink } from './ExternalLink';

interface Props {
  authorization: Authorization;
  signature: Hex;
  digest: Hex;
}

export function TechnicalDetails({ authorization: a, signature, digest }: Props) {
  const scheme = inspectLmsKey(a.publicKey);
  const calldata = encodeFunctionData({
    abi: accountAbi,
    functionName: 'execute',
    args: [a.target, a.value, a.data, a.callGas, a.nonce, a.deadline, signature],
  });
  const rows: [string, string][] = [
    [
      'Scheme',
      `${schemeName(scheme)}, RFC 8554 (LMS type ${scheme.lmsType}, LM-OTS type ${scheme.lmotsType}); one-time leaf ${leafIndex(signature)} of ${formatNumber(scheme.capacity)}`,
    ],
    ['Signed digest (EIP-712, no personal_sign prefix)', digest],
    [
      'Covers',
      `chain ${a.chainId}, account ${a.account}, target ${a.target}, value ${a.value}, calldata ${a.data}, callGas ${a.callGas}, nonce ${a.nonce}, deadline ${a.deadline}, signer epoch ${a.signerEpoch}`,
    ],
    ['Public key', `${byteLength(a.publicKey)} bytes: ${a.publicKey}`],
    ['Signature', `${formatNumber(byteLength(signature))} bytes: ${signature.slice(0, 42)}…`],
    ['execute() calldata', `${formatNumber(byteLength(calldata))} bytes`],
    ['Verifier success value', '0x024ad318 (ERC-7913)'],
  ];
  return (
    <details className="details">
      <summary>Technical details</summary>
      <dl>
        {rows.map(([term, value]) => (
          <div key={term}>
            <dt>{term}</dt>
            <dd>
              <code>{value}</code>
            </dd>
          </div>
        ))}
        <div>
          <dt>Contracts on Sepolia</dt>
          <dd>
            <ExternalLink href={explorer('address', deployment.verifier)}>Verifier</ExternalLink>
            {' · '}
            <ExternalLink href={explorer('address', deployment.account)}>Account</ExternalLink>
            {' · '}
            <ExternalLink href={explorer('address', deployment.counter)}>Counter</ExternalLink>
          </dd>
        </div>
      </dl>
    </details>
  );
}
