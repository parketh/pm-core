import { buildBabyjub } from 'circomlibjs'
import { randomBytes, createHash } from 'crypto'

export type PublicKey = {
  x: bigint
  y: bigint
}

export interface Keypair {
  privateKey: bigint
  publicKey: PublicKey
}

export const generatePrivateKey = async (seed?: string): Promise<bigint> => {
  const babyJub = await buildBabyjub()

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
