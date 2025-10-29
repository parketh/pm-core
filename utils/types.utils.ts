export const bigintToHex = (bigint: bigint) => {
  return '0x' + bigint.toString(16).padStart(64, '0')
}

export const padHex = (hex: string, length: number = 64) => {
  return '0x' + hex.slice(2).padStart(length, '0')
}
