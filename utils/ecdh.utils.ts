import { buildBabyjub } from 'circomlibjs'
import { poseidon } from '@iden3/js-crypto'
import { generatePrivateKey, PublicKey } from './keypair.utils'
import { createHash, randomBytes } from 'crypto'

// BabyJubJub field size
const FIELD_SIZE = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

export const generateBlinding = async (seed?: string): Promise<bigint> => {
  return await randomBigInt(126n, seed)
}

export const generateNullifier = async (seed?: string): Promise<bigint> => {
  return await randomBigInt(126n, seed)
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

// Encrypt two packed values using ECDH and Poseidon-derived keystream
export const encryptPacked = async (
  input0: bigint,
  input1: bigint,
  senderPrivateKey: bigint,
  recipientPublicKey: PublicKey,
  nonce: bigint,
): Promise<bigint> => {
  // Pack the two values
  const packed = packValues(input0, input1)

  // Encrypt the packed value
  return await encrypt(packed, senderPrivateKey, recipientPublicKey, nonce)
}

// Decrypt ciphertext and unpack into two values
export const decryptPacked = async (
  ciphertext: bigint,
  recipientPrivateKey: bigint,
  senderPublicKey: PublicKey,
  nonce: bigint,
): Promise<{ input0: bigint; input1: bigint }> => {
  // Decrypt the ciphertext
  const packed = await decrypt(ciphertext, recipientPrivateKey, senderPublicKey, nonce)

  // Unpack the decrypted value
  return unpackValues(packed)
}

// Encrypt value for own backup
export const encryptSelf = async (plaintext: bigint, privateKey: bigint): Promise<bigint> => {
  // Derive symmetric key
  const symmetricKey = deriveKeystream([privateKey])

  // Encrypt
  const ciphertext = (plaintext + symmetricKey) % FIELD_SIZE

  return ciphertext
}

// Decrypt value for own backup
export const decryptSelf = async (ciphertext: bigint, privateKey: bigint): Promise<bigint> => {
  // Derive symmetric key
  const symmetricKey = deriveKeystream([privateKey])

  // Decrypt
  const plaintext = (ciphertext - symmetricKey + FIELD_SIZE) % FIELD_SIZE

  return plaintext
}

// Encrypt two packed values for own backup
export const encryptSelfPacked = async (
  input0: bigint,
  input1: bigint,
  privateKey: bigint,
): Promise<bigint> => {
  // Pack the two values
  const packed = packValues(input0, input1)

  // Encrypt the packed value
  return await encryptSelf(packed, privateKey)
}

// Decrypt ciphertext and unpack into two values for own backup
export const decryptSelfPacked = async (
  ciphertext: bigint,
  privateKey: bigint,
): Promise<{ input0: bigint; input1: bigint }> => {
  // Decrypt the ciphertext
  const packed = await decryptSelf(ciphertext, privateKey)

  // Unpack the decrypted value
  return unpackValues(packed)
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

// Pack two 126-bit values into one felt
// packed = input0 * 2^126 + input1
const packValues = (input0: bigint, input1: bigint): bigint => {
  // range checks
  if (input0 >= 1n << 126n) {
    throw new Error('input0 exceeds 126 bits')
  }
  if (input1 >= 1n << 126n) {
    throw new Error('input1 exceeds 126 bits')
  }

  return input0 * (1n << 126n) + input1
}

// Unpack a packed field element into two 126-bit values
// input0 = packed / 2^126, input1 = packed % 2^126
const unpackValues = (packed: bigint): { input0: bigint; input1: bigint } => {
  const input0 = packed / (1n << 126n)
  const input1 = packed % (1n << 126n)

  return { input0, input1 }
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
