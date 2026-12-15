#!/usr/bin/env node
/**
 * Writes the files of HenryCooper86/oxaudit-action, the repository GitHub
 * Marketplace lists, for one published release:
 *
 *   node tools/prepare-action-mirror.mjs v0.5.0 <output-dir>
 *
 * It copies action/action.yml, action/README.md and LICENSE, with the action's
 * default version and the README's examples set to that release, so the
 * mirror's tag v0.5.0 installs oxaudit-cli v0.5.0. Marketplace refuses a
 * repository with workflow files, so the mirror holds nothing else.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const VERSION_DEFAULT = /^( {2}version:\n(?: {4}.*\n)*? {4}default: )v\d+\.\d+\.\d+$/m;
const README_PIN = /HenryCooper86\/oxaudit-action@v\d+\.\d+\.\d+/g;

export function mirrorFiles(tag, { action, readme, license }) {
  if (!/^v\d+\.\d+\.\d+$/.test(tag)) {
    throw new Error(`Expected a release tag such as v0.5.0; got ${tag}.`);
  }
  if (!VERSION_DEFAULT.test(action)) {
    throw new Error("action/action.yml: the version input has no `default: vX.Y.Z` line.");
  }
  if (!readme.match(README_PIN)) {
    throw new Error("action/README.md: no HenryCooper86/oxaudit-action@vX.Y.Z example found.");
  }
  // GitHub Marketplace refuses a release whose action.yml breaks these.
  const name = action.match(/^name: (.+)$/m)?.[1] ?? "";
  const description = action.match(/^description: (.+)$/m)?.[1] ?? "";
  if (!name || !description || !/^ {2}icon: \S+$/m.test(action) || !/^ {2}color: \S+$/m.test(action)) {
    throw new Error("action/action.yml needs a name, a one-line description and branding icon and color.");
  }
  if (description.length >= 125) {
    throw new Error(`action/action.yml: Marketplace needs a description under 125 characters; it has ${description.length}.`);
  }
  if (/^\s*-?\s*uses:\s*\.\//m.test(action)) {
    throw new Error("action/action.yml uses a local path, which does not exist in the mirror.");
  }
  return {
    "action.yml": action.replace(VERSION_DEFAULT, `$1${tag}`),
    "README.md": readme.replaceAll(README_PIN, `HenryCooper86/oxaudit-action@${tag}`),
    LICENSE: license,
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [tag, out] = process.argv.slice(2);
  if (!tag || !out) {
    console.error("usage: node tools/prepare-action-mirror.mjs <tag> <output-dir>");
    process.exit(2);
  }
  try {
    const files = mirrorFiles(tag, {
      action: readFileSync("action/action.yml", "utf8"),
      readme: readFileSync("action/README.md", "utf8"),
      license: readFileSync("LICENSE", "utf8"),
    });
    mkdirSync(out, { recursive: true });
    for (const [name, text] of Object.entries(files)) writeFileSync(join(out, name), text);
    console.log(`Wrote ${Object.keys(files).join(", ")} for ${tag} to ${out}.`);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
