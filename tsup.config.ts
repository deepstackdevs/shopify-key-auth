import { readFileSync } from 'node:fs';
import { defineConfig } from 'tsup';

const pkg = JSON.parse(readFileSync('./package.json', 'utf8')) as { version: string };

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    cli: 'src/cli.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  define: {
    __PKG_VERSION__: JSON.stringify(pkg.version),
  },
  banner: ({ format }) => {
    // Only add executable shebang to CLI entry in ESM format
    return {};
  },
});
