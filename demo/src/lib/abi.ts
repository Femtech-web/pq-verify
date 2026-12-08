import { parseAbi } from 'viem';

/** ABI of contracts/examples/ProtectedCounter.sol. */
export const counterAbi = parseAbi([
  'function number() view returns (uint256)',
  'function account() view returns (address)',
  'function setNumber(uint256 number_)',
  'error Unauthorized()',
]);

/** ABI of contracts/playground/PlaygroundFactory.sol. */
export const factoryAbi = parseAbi([
  'function create(bytes publicKey) returns (address account, address counter)',
  'function verifier() view returns (address)',
  'function accountOf(bytes32 keyHash) view returns (address)',
  'function counterOf(address account) view returns (address)',
  'function createdOnDay(uint256 day) view returns (uint256)',
  'event Created(address indexed account, address indexed counter, bytes publicKey)',
  'error InvalidKey()',
  'error AlreadyCreated()',
]);
