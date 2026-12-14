import js from '@eslint/js';
import babelParser from '@babel/eslint-parser';
import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import globals from 'globals';

const securityRules = {
  'no-eval': 'error',
  'no-implied-eval': 'error',
  'no-new-func': 'error',
  'no-script-url': 'error',
  'no-restricted-properties': [
    'error',
    {
      object: 'Math',
      property: 'random',
      message:
        'Guvenlik kurali: Math.random() yasaktir. Yalnizca CSPRNG (node:crypto veya crypto.getRandomValues) kullanin.',
    },
  ],
  'no-restricted-globals': [
    'error',
    {
      name: 'fetch',
      message: 'Guvenlik kurali: KilitDoc %100 cevrimdisidir; harici ag istegi yasaktir.',
    },
    {
      name: 'XMLHttpRequest',
      message: 'Guvenlik kurali: KilitDoc %100 cevrimdisidir; harici ag istegi yasaktir.',
    },
    {
      name: 'WebSocket',
      message: 'Guvenlik kurali: KilitDoc %100 cevrimdisidir; harici ag istegi yasaktir.',
    },
    {
      name: 'EventSource',
      message: 'Guvenlik kurali: KilitDoc %100 cevrimdisidir; harici ag istegi yasaktir.',
    },
  ],
};

const tsParserOptions = {
  ecmaVersion: 'latest',
  sourceType: 'module',
  requireConfigFile: false,
  babelOptions: {
    babelrc: false,
    configFile: false,
    parserOpts: {
      plugins: ['typescript'],
    },
  },
};

const tsxParserOptions = {
  ecmaVersion: 'latest',
  sourceType: 'module',
  requireConfigFile: false,
  babelOptions: {
    babelrc: false,
    configFile: false,
    parserOpts: {
      plugins: ['typescript', 'jsx'],
    },
  },
};

export default [
  {
    ignores: ['dist/**', 'node_modules/**', 'coverage/**'],
  },
  js.configs.recommended,
  {
    files: ['src/ui/**/*.tsx'],
    languageOptions: {
      parser: babelParser,
      parserOptions: tsxParserOptions,
      globals: {
        ...globals.browser,
      },
    },
    plugins: {
      'react-hooks': reactHooks,
      'react-refresh': reactRefresh,
    },
    rules: {
      ...securityRules,
      ...reactHooks.configs.recommended.rules,
      'react-refresh/only-export-components': ['error', { allowConstantExport: true }],
      'no-console': 'error',
      'no-undef': 'off',
      'no-unused-vars': 'off',
    },
  },
  {
    files: ['src/ui/**/*.ts'],
    languageOptions: {
      parser: babelParser,
      parserOptions: tsParserOptions,
      globals: {
        ...globals.browser,
      },
    },
    rules: {
      ...securityRules,
      'no-console': 'error',
      'no-undef': 'off',
      'no-unused-vars': 'off',
    },
  },
  {
    files: ['src/main/**/*.ts', 'src/core/**/*.ts', 'src/shared/**/*.ts'],
    languageOptions: {
      parser: babelParser,
      parserOptions: tsParserOptions,
      globals: {
        ...globals.node,
      },
    },
    rules: {
      ...securityRules,
      'no-console': 'error',
      'no-undef': 'off',
      'no-unused-vars': 'off',
    },
  },
  {
    files: ['tests/**/*.ts', 'vite.config.ts', 'vitest.config.ts'],
    languageOptions: {
      parser: babelParser,
      parserOptions: tsParserOptions,
      globals: {
        ...globals.node,
      },
    },
    rules: {
      ...securityRules,
      'no-undef': 'off',
      'no-unused-vars': 'off',
    },
  },
  {
    files: ['scripts/**/*.mjs', 'eslint.config.js'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: {
        ...globals.node,
      },
    },
    rules: {
      ...securityRules,
    },
  },
];
