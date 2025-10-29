import 'dotenv/config'

interface Env {
  DEPLOYER_PRIVATE_KEY: string
  ADMIN_PM_PUBKEY_X: string
  ADMIN_PM_PUBKEY_Y: string
  SIMULATE: boolean
  WITHDRAW_FEE_BPS: number
}

const requiredEnvVars = [
  'DEPLOYER_PRIVATE_KEY',
  'ADMIN_PM_PUBKEY_X',
  'ADMIN_PM_PUBKEY_Y',
  'SIMULATE',
  'WITHDRAW_FEE_BPS',
] as const

requiredEnvVars.forEach((envVar) => {
  if (!process.env[envVar]) {
    throw new Error(`Environment variable ${envVar} is not set`)
  }
})

export const env: Env = {
  DEPLOYER_PRIVATE_KEY: process.env.DEPLOYER_PRIVATE_KEY!,
  ADMIN_PM_PUBKEY_X: process.env.ADMIN_PM_PUBKEY_X!,
  ADMIN_PM_PUBKEY_Y: process.env.ADMIN_PM_PUBKEY_Y!,
  SIMULATE: process.env.SIMULATE === 'true',
  WITHDRAW_FEE_BPS: parseInt(process.env.WITHDRAW_FEE_BPS!),
}
