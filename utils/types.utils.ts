export const bigintToHex = (bigint: bigint) => {
  return '0x' + bigint.toString(16).padStart(64, '0')
}
