// Makes assets/ajv.min.js: ajv and ajv-formats of the Node runner, in the version that is installed there, as one script.
//   node tools/build-ajv.mjs <folder of the Node runner> <folder with node_modules/esbuild>
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const [runner, tools] = process.argv.slice(2).map((folder) => path.resolve(folder));
const esbuild = createRequire(path.join(tools, 'package.json'))('esbuild');
const version = (name) => JSON.parse(readFileSync(path.join(runner, 'node_modules', name, 'package.json'), 'utf8')).version;
const { outputFiles } = await esbuild.build({
  stdin: {
    resolveDir: runner,
    contents: `
      import { Ajv } from 'ajv';
      import { Ajv2019 } from 'ajv/dist/2019.js';
      import { Ajv2020 } from 'ajv/dist/2020.js';
      import formats from 'ajv-formats';
      globalThis.AjvOfRunner = { Ajv, Ajv2019, Ajv2020, addFormats: formats.default ?? formats };`,
  },
  bundle: true,
  minify: true,
  write: false,
  format: 'iife',
  target: 'es2022',
  platform: 'neutral',
  mainFields: ['main'],
  legalComments: 'none',
});
const target = new URL('../assets/ajv.min.js', import.meta.url);
writeFileSync(target, `/*! ajv ${version('ajv')}, ajv-formats ${version('ajv-formats')} and what they need, MIT */\n${outputFiles[0].text}`);
console.log(`${outputFiles[0].text.length} bytes`);
