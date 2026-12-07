import { hexToBytes, type Hex } from 'viem';

export const byteLength = (hex: Hex) => hexToBytes(hex).length;

export const formatNumber = (value: bigint | number) => value.toLocaleString('en-US');

export const leafIndex = (signature: Hex) => new DataView(hexToBytes(signature).buffer).getUint32(0);

export const schemeName = (scheme: { height: number; lmotsType: number }) =>
  `LMS H${scheme.height}/W${[1, 2, 4, 8][scheme.lmotsType - 1]}`;
