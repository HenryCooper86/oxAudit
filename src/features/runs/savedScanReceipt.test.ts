import { beforeEach, expect, test, vi } from 'vitest';
import { api } from '../../lib/api';
import type { CanonicalRun } from '../../lib/types';
import { readSavedScanReceipt } from './savedScanReceipt';
vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));
const run: CanonicalRun = { id: 'failed-image', kind: 'image', targetLabel: 'registry/app', state: 'failed', attempt: 1, createdAtMs: 1, updatedAtMs: 2, engineIds: [], rulePackIds: [], providerSnapshotIds: [], warnings: [{ code: 'imagePull', message: 'Image pull failed' }] };
beforeEach(() => { vi.spyOn(api, 'listCanonicalRuns').mockResolvedValue([run]); });
test('a failed attempt without a display projection still reports its canonical identity and failure', async () => {
  vi.spyOn(api, 'loadCanonicalProjectionMetadata').mockRejectedValue(new Error('Projection unavailable'));
  const saved = await readSavedScanReceipt('image', 'registry/app');
  expect(saved.attempt).toMatchObject({ id: 'failed-image', state: 'failed' });
  expect(saved.data).toBeNull();
  expect(saved.loadError).toMatch(/Projection unavailable/);
});
test('projection state cannot supersede an authoritative incomplete receipt', async () => {
  vi.mocked(api.listCanonicalRuns).mockResolvedValue([{ ...run, state: 'incomplete' }]);
  vi.spyOn(api, 'loadCanonicalProjectionMetadata').mockResolvedValue({ kind: 'pagedProjection', projectionKind: 'image', sections: {}, projection: { runId: 'failed-image', state: 'completed' } });
  expect((await readSavedScanReceipt('image', 'registry/app')).data).toMatchObject({ runId: 'failed-image', state: 'incomplete' });
});
test('a projection for the wrong run remains unavailable rather than being shown as the selected receipt', async () => {
  vi.mocked(api.listCanonicalRuns).mockResolvedValue([{ ...run, state: 'completed' }]);
  vi.spyOn(api, 'loadCanonicalProjectionMetadata').mockResolvedValue({ kind: 'pagedProjection', projectionKind: 'image', sections: {}, projection: { runId: 'unrelated-image' } });
  const saved = await readSavedScanReceipt('image', 'registry/app');
  expect(saved.data).toBeNull();
  expect(saved.loadError).toMatch(/different run/);
});

test('ordinary saved restore uses paged metadata and keeps the original receipt beside a newer failure', async () => {
  vi.mocked(api.listCanonicalRuns).mockResolvedValue([run, { ...run, id: 'original-image', state: 'completed', updatedAtMs: 1 }]);
  const full = vi.spyOn(api, 'loadCanonicalProjection').mockRejectedValue(new Error('Complete loading is only for explicit actions'));
  vi.spyOn(api, 'loadCanonicalProjectionMetadata').mockResolvedValue({ kind: 'pagedProjection', projectionKind: 'image', sections: { components: 10000 }, projection: { runId: 'original-image', result: { components: [] } } });
  const saved = await readSavedScanReceipt('image', 'registry/app');
  expect(saved.data).toMatchObject({ runId: 'original-image', state: 'completed' });
  expect(saved.receipt?.id).toBe('original-image');
  expect(saved.attempt?.id).toBe('failed-image');
  expect(saved.sections).toEqual({ components: 10000 });
  expect(full).not.toHaveBeenCalled();
});

test('a newer failed attempt with saved evidence restores before an older completed receipt', async () => {
  const failed: CanonicalRun = { ...run, updatedAtMs: 2 };
  const older: CanonicalRun = { ...run, id: 'original-image', state: 'completed', updatedAtMs: 1 };
  vi.mocked(api.listCanonicalRuns).mockResolvedValue([failed, older]);
  vi.spyOn(api, 'loadCanonicalProjectionMetadata').mockResolvedValue({ kind: 'pagedProjection', projectionKind: 'image', sections: { components: 7 }, projection: { runId: 'failed-image', result: { components: [] } } });
  const saved = await readSavedScanReceipt('image', 'registry/app');
  expect(saved.data).toMatchObject({ runId: 'failed-image', state: 'failed' });
  expect(saved.receipt?.id).toBe('failed-image');
  expect(saved.attempt?.id).toBe('failed-image');
  expect(saved.sections).toEqual({ components: 7 });
});

test('a target absent from a full run window reports incomplete history instead of no evidence', async () => {
  const full = Array.from({ length: 100 }, (_, i) => ({ ...run, id: `image-${i}`, targetLabel: `other/${i}`, updatedAtMs: 1000 - i }));
  vi.mocked(api.listCanonicalRuns).mockResolvedValue(full);
  const saved = await readSavedScanReceipt('image', 'registry/app');
  expect(saved.data).toBeNull();
  expect(saved.receipt).toBeNull();
  expect(saved.loadError).toMatch(/may be incomplete/);
});

test('a target absent from a complete window still reports genuine absence', async () => {
  vi.mocked(api.listCanonicalRuns).mockResolvedValue([{ ...run, targetLabel: 'other/app', updatedAtMs: 3 }]);
  const saved = await readSavedScanReceipt('image', 'registry/app');
  expect(saved.data).toBeNull();
  expect(saved.receipt).toBeNull();
  expect(saved.loadError).toBeNull();
});
