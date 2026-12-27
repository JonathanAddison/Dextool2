import globals from 'globals';

// Frida GumJS runtime globals (see @types/frida-gum)
const frida = {
  send: 'readonly', recv: 'readonly', rpc: 'readonly', Module: 'readonly', Process: 'readonly',
  Backtracer: 'readonly', DebugSymbol: 'readonly',
  Memory: 'readonly', Interceptor: 'readonly', NativeFunction: 'readonly', NativePointer: 'readonly',
  ptr: 'readonly', Script: 'readonly', Thread: 'readonly', Int64: 'readonly', UInt64: 'readonly',
  setTimeout: 'readonly', setInterval: 'readonly', clearTimeout: 'readonly', clearInterval: 'readonly',
  setImmediate: 'writable', clearImmediate: 'writable', queueMicrotask: 'writable',
  TextEncoder: 'writable', TextDecoder: 'writable', console: 'writable'
};

export default [{
  files: ['agent/**/*.js'],
  languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: { ...globals.es2021, ...frida } },
  rules: {
    'no-undef': 'error', 'no-redeclare': 'error', 'no-dupe-keys': 'error', 'no-unreachable': 'error',
    'no-const-assign': 'error', 'no-self-assign': 'error', 'no-cond-assign': 'error', 'no-fallthrough': 'error',
    'no-func-assign': 'error', 'no-import-assign': 'error', 'no-loss-of-precision': 'error',
    'no-sparse-arrays': 'error', 'no-unsafe-finally': 'error', 'use-isnan': 'error', 'valid-typeof': 'error',
    'no-unused-vars': ['warn', { args: 'none', caughtErrors: 'none' }]
  }
}, {
  files: ['tests/js/**/*.mjs'],
  languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: { ...globals.es2021, ...globals.node } },
  rules: { 'no-undef': 'error', 'no-unused-vars': ['warn', { args: 'none', caughtErrors: 'none' }] }
}];
