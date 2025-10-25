import eslint from '@eslint/js'
import tseslint from 'typescript-eslint'
import prettier from 'eslint-config-prettier'

export default tseslint.config(
  // Ignore patterns
  {
    ignores: [
      'node_modules/',
      'build/',
      'out/',
      'dist/',
      'artifacts/',
      'cache/',
      'typechain/',
      'typechain-types/',
      'coverage/',
      'lib/',
      '*.config.js',
    ],
  },

  // Base config for all files
  eslint.configs.recommended,

  // TypeScript-specific config
  ...tseslint.configs.recommended,

  // Custom rules
  {
    languageOptions: {
      ecmaVersion: 2020,
      sourceType: 'module',
      parserOptions: {
        project: './tsconfig.json',
      },
      globals: {
        node: true,
        mocha: true,
        es2020: true,
      },
    },
    rules: {
      '@typescript-eslint/no-explicit-any': 'warn',
      '@typescript-eslint/no-unused-vars': [
        'error',
        {
          argsIgnorePattern: '^_',
          varsIgnorePattern: '^_',
        },
      ],
      '@typescript-eslint/explicit-module-boundary-types': 'off',
      'no-console': 'off',
      '@typescript-eslint/no-unused-expressions': 'off',
      'no-unused-expressions': 'off',
    },
  },

  // Prettier must be last to override other configs
  prettier,
)
