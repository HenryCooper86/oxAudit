#!/usr/bin/env node
/**
 * Decides whether a desktop bundle is signed, and refuses the cases nobody
 * chose:
 *
 *   every credential present  -> signed
 *   none, unsigned allowed    -> unsigned (the release notes say so)
 *   none, unsigned refused    -> fails
 *   some present              -> fails: a half-configured certificate is a
 *                                mistake, never a reason to ship unsigned
 *
 * `--allow-unsigned` is passed by the release workflow. Under GitHub Actions
 * the answer is written to the step output `signed`.
 */
import { appendFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const REQUIRED_BY_PLATFORM = Object.freeze({
  linux: Object.freeze([]),
  macos: Object.freeze([
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_SIGNING_IDENTITY",
    "APPLE_ID",
    "APPLE_PASSWORD",
    "APPLE_TEAM_ID",
  ]),
  windows: Object.freeze(["WINDOWS_CERTIFICATE", "WINDOWS_CERTIFICATE_PASSWORD"]),
});

function normalizePlatform(platform) {
  switch (String(platform).trim().toLowerCase()) {
    case "linux":
      return "linux";
    case "darwin":
    case "macos":
      return "macos";
    case "win32":
    case "windows":
      return "windows";
    default:
      throw new Error(`unsupported release platform: ${platform}`);
  }
}

export function requiredSigningEnvironment(platform) {
  return [...REQUIRED_BY_PLATFORM[normalizePlatform(platform)]];
}

export function missingSigningEnvironment(platform, environment = process.env) {
  return requiredSigningEnvironment(platform).filter((name) => {
    const value = environment[name];
    return typeof value !== "string" || value.trim().length === 0;
  });
}

/** "signed", "unsigned", or "refused" with the credentials that are missing. */
export function signingDecision(platform, { allowUnsigned = false, environment = process.env } = {}) {
  const required = requiredSigningEnvironment(platform);
  const missing = missingSigningEnvironment(platform, environment);
  if (missing.length === 0) return { state: "signed", missing };
  if (missing.length === required.length && allowUnsigned) return { state: "unsigned", missing };
  return { state: "refused", missing };
}

function main() {
  const [platform, ...flags] = process.argv.slice(2);
  if (!platform || flags.some((flag) => flag !== "--allow-unsigned")) {
    console.error("usage: node tools/require-release-signing.mjs <Linux|macOS|Windows> [--allow-unsigned]");
    process.exitCode = 2;
    return;
  }

  let decision;
  try {
    decision = signingDecision(platform, { allowUnsigned: flags.includes("--allow-unsigned") });
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 2;
    return;
  }

  if (decision.state === "refused") {
    console.error(`release signing is incomplete; missing: ${decision.missing.join(", ")}`);
    process.exitCode = 1;
    return;
  }

  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `signed=${decision.state === "signed"}\n`);
  }
  console.log(
    decision.state === "signed"
      ? `release signing preflight passed for ${platform}`
      : `no signing credentials for ${platform}; the installer will be unsigned`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
