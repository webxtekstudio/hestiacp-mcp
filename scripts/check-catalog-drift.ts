import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { GENERATED_CATALOG } from '../src/catalog/generated-catalog.js';
import { buildCatalogFromRoot, resolveHestiaRoot } from './generate-catalog.js';

function main(): void {
  const hestiaRoot = resolveHestiaRoot(process.argv.slice(2));
  const fresh = buildCatalogFromRoot(hestiaRoot, GENERATED_CATALOG.metadata.generatedAt);

  const errors: string[] = [];

  if (fresh.metadata.verifiedHestiaVersion !== GENERATED_CATALOG.metadata.verifiedHestiaVersion) {
    errors.push(
      `Version mismatch: expected ${fresh.metadata.verifiedHestiaVersion}, found ${GENERATED_CATALOG.metadata.verifiedHestiaVersion}`,
    );
  }

  if (fresh.metadata.commandCount !== GENERATED_CATALOG.metadata.commandCount) {
    errors.push(
      `Command count mismatch: expected ${fresh.metadata.commandCount}, found ${GENERATED_CATALOG.metadata.commandCount}`,
    );
  }

  const existingByName = new Map(GENERATED_CATALOG.commands.map((cmd) => [cmd.name, cmd]));
  const freshByName = new Map(fresh.commands.map((cmd) => [cmd.name, cmd]));

  for (const name of freshByName.keys()) {
    if (!existingByName.has(name)) {
      errors.push(`Missing command in generated catalog: ${name}`);
    }
  }

  for (const name of existingByName.keys()) {
    if (!freshByName.has(name)) {
      errors.push(`Extra command in generated catalog: ${name}`);
    }
  }

  for (const [name, freshCmd] of freshByName.entries()) {
    const existingCmd = existingByName.get(name);
    if (!existingCmd) continue;
    if (JSON.stringify(freshCmd) !== JSON.stringify(existingCmd)) {
      errors.push(`Spec drift detected for ${name}`);
    }
  }

  if (errors.length > 0) {
    console.error('Catalog drift detected:');
    for (const err of errors.slice(0, 25)) {
      console.error(`- ${err}`);
    }
    if (errors.length > 25) {
      console.error(`...and ${errors.length - 25} more.`);
    }
    process.exit(1);
  }

  console.log(
    `Catalog OK: ${GENERATED_CATALOG.metadata.commandCount} commands match HestiaCP ${GENERATED_CATALOG.metadata.verifiedHestiaVersion}.`,
  );
}

const isEntrypoint =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  main();
}
