#!/usr/bin/env node
/**
 * Fetch an OWASP Benchmark suite into a working directory for measurement.
 *
 * oxAudit's own corpus is written by the same people who write its rules, so
 * it can only ever answer "does it still do what we meant?". It cannot answer
 * "is it any good?" — a corpus you tuned against proves little, and the README
 * says so. The OWASP Benchmark is ground truth nobody here authored: 2,740
 * generated Java servlets (`--suite java`, the default) and 1,230 generated
 * Python Flask handlers (`--suite python`), each labelled vulnerable or safe
 * by the project that generated them.
 *
 * Neither is vendored, for two reasons that point the same way:
 *
 *   - They are GPL (2.0 for Java, 3.0 for Python) and oxAudit is Apache-2.0.
 *     Redistributing them inside this repository would be a licensing
 *     problem. Fetching them locally to measure against is not.
 *   - The Java suite is 239MB, most of which is git history and build
 *     scaffolding nobody needs to read a score.
 *
 * So the harness lives here and the corpus is fetched on demand, pinned to a
 * commit so a score is reproducible rather than a snapshot of whatever HEAD
 * happened to be.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/**
 * Every suite, pinned so a published score can be reproduced, not merely
 * repeated. `expectations` is the ground-truth file the scorer recognises the
 * suite by; `evaluator` names the scoring contract recorded with each result.
 */
export const SUITES = {
  java: {
    name: "OWASP Benchmark (Java)",
    repository: "https://github.com/OWASP-Benchmark/BenchmarkJava",
    commit: "550021e915c06cbcf994d97bc258128b78d890db",
    target: join(ROOT, "benchmarks", "external", "owasp-benchmark"),
    expectations: "expectedresults-1.2.csv",
    evaluator: "owasp-java-cwe-v1",
    license: "GPL-2.0",
  },
  python: {
    name: "OWASP Benchmark for Python",
    repository: "https://github.com/OWASP-Benchmark/BenchmarkPython",
    commit: "f1291485808b66e20ddb6b01b10dc71b3df8c8ba",
    target: join(ROOT, "benchmarks", "external", "owasp-benchmark-python"),
    expectations: "expectedresults-0.1.csv",
    evaluator: "owasp-python-cwe-v1",
    license: "GPL-3.0",
  },
};

/** The named suite, or an error listing the ones that exist. */
export function suite(id) {
  if (!Object.hasOwn(SUITES, id)) throw new Error(`Unknown suite ${JSON.stringify(id)}; expected one of ${Object.keys(SUITES).join(", ")}`);
  return SUITES[id];
}

export const REPOSITORY = SUITES.java.repository;
export const COMMIT = SUITES.java.commit;
const TARGET = SUITES.java.target;

function git(args, options = {}) {
  // Inherited output is deliberately visible during clone/checkout. It has no
  // captured return value, so it must not be treated as a string.
  return execFileSync("git", args, { encoding: "utf8", stdio: "pipe", ...options })?.trim() ?? "";
}

function currentCommit(target) {
  try {
    return git(["-C", target, "rev-parse", "HEAD"]);
  } catch {
    return null;
  }
}

/** Parameters support local real-Git contract tests; the CLI always uses the pin. */
export function fetchBenchmark({ repository = REPOSITORY, commit = COMMIT, target = TARGET, force = false } = {}) {
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error("Expected a full commit SHA");
  const current = currentCommit(target);
  if (current === commit && !force) {
    console.log(`Benchmark already at ${commit.slice(0, 12)}.`);
    return { target, commit };
  }
  if (existsSync(target)) {
    if (!force) throw new Error(`${target} is at a different commit or is not a verified checkout. Re-run with --force to replace it.`);
    rmSync(target, { recursive: true, force: true });
  }
  mkdirSync(dirname(target), { recursive: true });
  console.log(`Fetching ${repository} at ${commit.slice(0, 12)}…`);
  // A full clone, then a checkout of the pin: the commit is not necessarily a
  // branch tip, and --depth 1 cannot fetch an arbitrary commit from a server
  // that has not enabled uploadpack.allowReachableSHA1InWant.
  git(["clone", "--quiet", repository, target], { stdio: "inherit" });
  git(["-C", target, "checkout", "--quiet", commit], { stdio: "inherit" });
  const resolved = currentCommit(target);
  if (resolved !== commit) throw new Error(`Checked out ${resolved}, expected ${commit}.`);
  return { target, commit };
}
/** Parse `[--suite java|python] [--force]`. */
export function parseArguments(args) {
  const usage = "Usage: fetch-external-benchmark.mjs [--suite java|python] [--force]";
  let chosen, force = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--force" && !force) force = true;
    else if (args[i] === "--suite" && chosen === undefined && i + 1 < args.length) chosen = args[++i];
    else throw new Error(usage);
  }
  chosen ??= "java";
  suite(chosen);
  return { suite: chosen, force };
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArguments(process.argv.slice(2)), chosen = suite(options.suite);
    const { target } = fetchBenchmark({ repository: chosen.repository, commit: chosen.commit, target: chosen.target, force: options.force });
    const shown = target.slice(ROOT.length + 1);
    console.log(`Fetched to ${shown} (${chosen.license}, not redistributed).\nScore it with:\n  cargo run --release --manifest-path src-tauri/Cargo.toml --bin oxaudit-cli -- external-benchmark --path ${shown}\n`);
  } catch (error) { console.error(`Could not fetch the benchmark: ${error.message}`); process.exitCode = 1; }
}
