import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { SignaturePacksSection } from "./SignaturePacks";
import type { InstalledSignaturePack, SignaturePackPreview } from "../../lib/types";

vi.mock("@tauri-apps/plugin-dialog", () => ({ open: vi.fn() }));
vi.mock("../../lib/transport", () => ({ serverMode: false }));

const push = vi.fn();
vi.mock("../../lib/stores", () => ({
  useToastStore: (selector: (state: { push: typeof push }) => unknown) =>
    selector({ push }),
}));

const listSignaturePacks = vi.fn();
const validateSignaturePack = vi.fn();
const installSignaturePack = vi.fn();
const setSignaturePackEnabled = vi.fn();
const removeSignaturePack = vi.fn();
vi.mock("../../lib/api", () => ({
  api: {
    listSignaturePacks: (...args: unknown[]) => listSignaturePacks(...args),
    validateSignaturePack: (...args: unknown[]) => validateSignaturePack(...args),
    installSignaturePack: (...args: unknown[]) => installSignaturePack(...args),
    setSignaturePackEnabled: (...args: unknown[]) => setSignaturePackEnabled(...args),
    removeSignaturePack: (...args: unknown[]) => removeSignaturePack(...args),
  },
}));

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void; reject: (reason?: unknown) => void } {
  // Node 22 ships this API; the project's ES2020 library omits its typings.
  const constructor = Promise as unknown as {
    withResolvers<T>(): { promise: Promise<T>; resolve: (value: T) => void; reject: (reason?: unknown) => void };
  };
  return constructor.withResolvers<T>();
}

const preview = (overrides: Partial<SignaturePackPreview> = {}): SignaturePackPreview => ({
  kind: "yara",
  fileCount: 1,
  ignoredCount: 0,
  ruleCount: 1,
  skipped: [],
  contentSha256: "a".repeat(64),
  detectedLicense: "MIT",
  totalBytes: 1024,
  protocols: null,
  notEvaluatedCount: 0,
  ...overrides,
});

const pack = (overrides: Partial<InstalledSignaturePack> = {}): InstalledSignaturePack => ({
  id: "yara.x",
  kind: "yara",
  name: "X",
  version: "1",
  license: "MIT",
  source: "",
  authors: "",
  contentSha256: "b".repeat(64),
  fileCount: 1,
  ruleCount: 1,
  skipped: [],
  enabled: true,
  installedAt: "2026-11-18T00:00:00Z",
  protocols: null,
  notEvaluatedCount: 0,
  ...overrides,
});

beforeEach(() => {
  vi.clearAllMocks();
});

test("a stale list response does not overwrite a newer refresh", async () => {
  const user = userEvent.setup();
  const first = deferred<InstalledSignaturePack[]>();
  const second = deferred<InstalledSignaturePack[]>();
  listSignaturePacks
    .mockReturnValueOnce(first.promise)
    .mockReturnValueOnce(second.promise);
  validateSignaturePack.mockResolvedValue(preview({ detectedLicense: "MIT" }));
  installSignaturePack.mockResolvedValue(pack());

  render(<SignaturePacksSection />);

  // Drive an install while the initial list read is still pending, so two
  // refreshes are in flight at once.
  fireEvent.change(screen.getByLabelText("Pack file or folder"), { target: { value: "/rules" } });
  await user.click(screen.getByRole("button", { name: "Inspect" }));
  await screen.findByRole("group", { name: "Pack preview" });
  await user.click(screen.getByRole("button", { name: "Install pack" }));
  await waitFor(() => expect(listSignaturePacks).toHaveBeenCalledTimes(2));

  // The newer read resolves first and is published.
  second.resolve([pack({ id: "fresh", name: "Fresh Pack" })]);
  expect(await screen.findByText("Fresh Pack")).toBeInTheDocument();

  // The stale mount read lands later and must be ignored.
  first.resolve([pack({ id: "stale", name: "Stale Pack" })]);
  await waitFor(() => expect(screen.queryByText("Stale Pack")).not.toBeInTheDocument());
  expect(screen.getByText("Fresh Pack")).toBeInTheDocument();
});
