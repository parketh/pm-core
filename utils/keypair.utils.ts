import { buildBabyjub } from 'circomlibjs'
import { randomBytes, createHash } from 'crypto'
import { bigintToHex } from './types.utils'

export type PublicKey = {
  x: bigint
  y: bigint
}

export interface Keypair {
  privateKey: bigint
  publicKey: PublicKey
}

// TODO: consider if a different blinding generation method is needed
export const generateBlinding = async (seed?: string): Promise<bigint> => {
  return await generatePrivateKey(seed)
}

export const generatePrivateKey = async (seed?: string): Promise<bigint> => {
  // generate random private key (253 bits for Baby Jubjub field)
  let privateKey: bigint
  if (seed) {
    const hash = createHash('sha256').update(seed).digest()
    privateKey = BigInt('0x' + hash.toString('hex')) & ((1n << 253n) - 1n)
  } else {
    const randomBuffer = randomBytes(32)
    privateKey = BigInt('0x' + randomBuffer.toString('hex')) & ((1n << 253n) - 1n)
  }

  return privateKey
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
