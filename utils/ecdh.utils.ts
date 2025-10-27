import { buildBabyjub } from 'circomlibjs'
import { poseidon } from '@iden3/js-crypto'
import { generatePrivateKey, PublicKey } from './keypair.utils'
import { createHash, randomBytes } from 'crypto'

// BabyJubJub field size
const FIELD_SIZE = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

export const generateSecret = async (seed?: string): Promise<bigint> => {
  return await randomBigInt(253n, seed)
}

export const generateNullifier = async (seed?: string): Promise<bigint> => {
  return await randomBigInt(253n, seed)
}

// Encrypt plaintext using ECDH and Poseidon-derived keystream
export const encrypt = async (
  plaintext: bigint,
  senderPrivateKey: bigint,
  recipientPublicKey: PublicKey,
  nonce: bigint,
): Promise<bigint> => {
  // range check
  if (plaintext >= FIELD_SIZE) {
    throw new Error('Plaintext exceeds field size')
  }

  // compute shared secret
  const sharedSecret = await computeSharedSecret(senderPrivateKey, recipientPublicKey)

  // derive keystream
  const keystream = deriveKeystream([sharedSecret.x, sharedSecret.y, nonce])

  // encrypt
  const ciphertext = (plaintext + keystream) % FIELD_SIZE

  return ciphertext
}

// Decrypt ciphertext using ECDH and Poseidon-derived keystream
export const decrypt = async (
  ciphertext: bigint,
  recipientPrivateKey: bigint,
  senderPublicKey: PublicKey,
  nonce: bigint,
): Promise<bigint> => {
  // compute shared secret
  const sharedSecret = await computeSharedSecret(recipientPrivateKey, senderPublicKey)

  // derive keystream
  const keystream = deriveKeystream([sharedSecret.x, sharedSecret.y, nonce])

  // decrypt
  const plaintext = (ciphertext - keystream + FIELD_SIZE) % FIELD_SIZE

  return plaintext
}

// Encrypt value for own backup
export const encryptSelf = async (
  plaintext: bigint,
  key: bigint,
  nonce: bigint,
): Promise<bigint> => {
  // Derive symmetric key
  const symmetricKey = deriveKeystream([key, nonce])

  // Encrypt
  const ciphertext = (plaintext + symmetricKey) % FIELD_SIZE

  return ciphertext
}

// Decrypt value for own backup
export const decryptSelf = async (
  ciphertext: bigint,
  key: bigint,
  nonce: bigint,
): Promise<bigint> => {
  // Derive symmetric key
  const symmetricKey = deriveKeystream([key, nonce])

  // Decrypt
  const plaintext = (ciphertext - symmetricKey + FIELD_SIZE) % FIELD_SIZE

  return plaintext
}

// Compute ECDH shared secret: S = privateKey * publicKey
const computeSharedSecret = async (
  privateKey: bigint,
  publicKey: PublicKey,
): Promise<{ x: bigint; y: bigint }> => {
  const babyJub = await buildBabyjub()

  // range check
  if (privateKey >= 1n << 253n) {
    throw new Error('Private key must be less than 2^253')
  }

  const publicKeyPoint = [babyJub.F.fromObject(publicKey.x), babyJub.F.fromObject(publicKey.y)] as [
    bigint,
    bigint,
  ]
  const sharedSecretPoint = babyJub.mulPointEscalar(publicKeyPoint, privateKey)

  return {
    x: babyJub.F.toObject(sharedSecretPoint[0]),
    y: babyJub.F.toObject(sharedSecretPoint[1]),
  }
}

// Derive keystream using Poseidon hash
const deriveKeystream = (inputs: bigint[]): bigint => {
  return poseidon.hash(inputs)
}

export const randomBigInt = async (bits: bigint, seed?: string): Promise<bigint> => {
  // generate random private key (253 bits for Baby Jubjub field)
  let privateKey: bigint
  if (seed) {
    const hash = createHash('sha256').update(seed).digest()
    privateKey = BigInt('0x' + hash.toString('hex')) & ((1n << bits) - 1n)
  } else {
    const randomBuffer = randomBytes(32)
    privateKey = BigInt('0x' + randomBuffer.toString('hex')) & ((1n << bits) - 1n)
  }

  return privateKey
}
