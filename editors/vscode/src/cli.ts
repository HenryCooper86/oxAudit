import { parseReport } from './report';

const INSTALL_URL = 'https://github.com/HenryCooper86/oxAudit#install';

/**
 * Whether this oxaudit-cli accepts `scan --cache-dir`, read from its own
 * `scan --help` text. Asking the binary is exact: a version comparison would
 * have to guess which release introduced the flag, and would be wrong for a
 * build from source.
 */
export function supportsCacheDir(scanHelp: string): boolean {
  return /(^|\s)--cache-dir(\s|$)/m.test(scanHelp);
}

/**
 * The arguments for one workspace scan. `cacheDir` is passed only when the
 * caller established that the CLI accepts it: an older CLI treats an unknown
 * flag as a usage error and would not scan at all.
 */
export function scanArguments(folder: string, cacheDir?: string): string[] {
  const args = ['scan', folder, '--format', 'json', '--quiet'];
  if (cacheDir) {
    args.push('--cache-dir', cacheDir);
  }
  return args;
}

/**
 * The output of a finished CLI run, or the error that run was for the
 * extension. `error` is what execFile reported: null for exit 0, otherwise
 * carrying the exit code (a number) or a spawn errno (a string).
 *
 * Exit 1 means findings are present, not a failure. Exit 3 is shared by a
 * scan that broke and one that ended incomplete because selected input was
 * not evaluated; the second still reports everything it did evaluate, and a
 * real finding must not vanish because one file was over the size cap. So
 * exit 3 counts as a result only when stdout holds that report.
 */
export function runResult(
  cliPath: string,
  error: { code?: string | number } | null,
  stdout: string,
  stderr: string,
): string {
  if (!error) {
    return stdout;
  }
  const code = error.code;
  if (code === 'ENOENT') {
    throw new Error(`oxaudit-cli not found at "${cliPath}". Install it first: ${INSTALL_URL}`);
  }
  if (code === 1 || (code === 3 && isScanReport(stdout))) {
    return stdout;
  }
  const detail = typeof stderr === 'string' && stderr.trim() ? `: ${stderr.trim()}` : '';
  throw new Error(`oxaudit-cli scan failed (exit ${String(code)})${detail}`);
}

function isScanReport(stdout: string): boolean {
  try {
    parseReport(stdout);
    return true;
  } catch {
    return false;
  }
}
