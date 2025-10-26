import { buildBabyjub } from 'circomlibjs'
import { randomBytes, createHash } from 'crypto'
import { bigintToHex } from './types.utils'
import { randomBigInt } from './ecdh.utils'

export type PublicKey = {
  x: bigint
  y: bigint
}

export interface Keypair {
  privateKey: bigint
  publicKey: PublicKey
}

export const generatePrivateKey = async (seed?: string): Promise<bigint> => {
  return await randomBigInt(253n, seed)
}

export const getPublicKey = async (privateKey: bigint): Promise<PublicKey> => {
  const babyJub = await buildBabyjub()

  // Validate private key is in range
  if (privateKey >= 1n << 253n) {
    throw new Error('Private key must be less than 2^253')
  }

  const publicKeyPoint = babyJub.mulPointEscalar(babyJub.Base8, privateKey)

  return {
    x: babyJub.F.toObject(publicKeyPoint[0]),
    y: babyJub.F.toObject(publicKeyPoint[1]),
  }
}

export const toSolidityInput = (publicKey: PublicKey) => {
  return {
    x: bigintToHex(publicKey.x),
    y: bigintToHex(publicKey.y),
  }
}
