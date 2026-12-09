/** A recent project's row label: its name, plus the parent folder when needed. */
export interface RecentLabel {
  name: string;
  /** Set only when another recent shares `name`, so the rows stay distinguishable. */
  parent?: string;
}

/** Path segments, accepting both `/` and Windows `\` separators. */
function segments(path: string): string[] {
  return path.split(/[\\/]+/).filter(Boolean);
}

/**
 * Row labels for the sidebar's recent projects, after oxFuzz. The display
 * name leads and the parent folder is added only for names that collide, so
 * two `api` checkouts read as `api  work` and `api  forks` while a unique name
 * stays bare. Names compare case-sensitively, as the filesystem paths do.
 */
export function recentLabels(
  projects: ReadonlyArray<{ canonicalPath: string; displayName: string }>,
): Map<string, RecentLabel> {
  const counts = new Map<string, number>();
  for (const { displayName } of projects) counts.set(displayName, (counts.get(displayName) ?? 0) + 1);
  return new Map(
    projects.map(({ canonicalPath, displayName }) => {
      if ((counts.get(displayName) ?? 0) < 2) return [canonicalPath, { name: displayName }];
      const parts = segments(canonicalPath);
      // The parent is the folder above the project folder itself.
      const parent = parts.length > 1 ? parts[parts.length - 2] : undefined;
      return [canonicalPath, parent ? { name: displayName, parent } : { name: displayName }];
    }),
  );
}
