import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, test, vi } from "vitest";

const opener = vi.hoisted(() => ({ openUrl: vi.fn(async (_url: string) => {}) }));
vi.mock("../lib/opener", () => opener);

import { SearchableMarkdown } from "./chat/SearchHighlight";
import { CveDossier } from "./CveDossier";
import { safeMarkdownHref } from "./MarkdownLink";
import type { CveDetail } from "../lib/types";

beforeEach(() => opener.openUrl.mockClear());

describe("safeMarkdownHref", () => {
  test.each([
    ["https://example.com/a", "https://example.com/a"],
    ["http://example.com", "http://example.com/"],
    ["mailto:sec@example.com", "mailto:sec@example.com"],
  ])("allows %s", (input, expected) => {
    expect(safeMarkdownHref(input)).toBe(expected);
  });

  test.each(["javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,hi", "file:///etc/passwd", "/settings", "#top", "", undefined])(
    "rejects %s",
    (input) => {
      expect(safeMarkdownHref(input)).toBeNull();
    },
  );
});

describe("AI markdown links", () => {
  test("open externally instead of navigating the app window", () => {
    render(<SearchableMarkdown content="See [the advisory](https://example.com/adv)." query="" />);
    const link = screen.getByRole("link", { name: "the advisory" });
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(link).toHaveAttribute("target", "_blank");
    const notCancelled = fireEvent.click(link);
    expect(notCancelled).toBe(false);
    expect(opener.openUrl).toHaveBeenCalledWith("https://example.com/adv");
  });

  test("disallowed schemes render as inert text", () => {
    render(<SearchableMarkdown content="[click me](javascript:alert(1))" query="" />);
    expect(screen.queryByRole("link")).toBeNull();
    const text = screen.getByText("click me");
    fireEvent.click(text);
    expect(opener.openUrl).not.toHaveBeenCalled();
  });

  test("GFM autolinks keep the safe-href rule", () => {
    render(
      <SearchableMarkdown
        content={"Visit https://example.com/x and www.example.org now.\n\n<javascript:alert(1)> and <data:text/html,hi>"}
        query=""
      />,
    );
    const hrefs = screen.getAllByRole("link").map((l) => l.getAttribute("href"));
    expect(hrefs).toEqual(["https://example.com/x", "http://www.example.org/"]);
    expect(document.body.textContent).toContain("javascript:alert(1)");
    expect(document.querySelector('a[href^="javascript"]')).toBeNull();
    expect(document.querySelector('a[href^="data"]')).toBeNull();
  });

  test("raw HTML stays disabled with GFM on", () => {
    const { container } = render(
      <SearchableMarkdown content={'<img src=x onerror="alert(1)"> <b>bold</b>'} query="" />,
    );
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
  });

  test("renders GFM tables, strikethrough and inert task lists", () => {
    const { container } = render(
      <SearchableMarkdown
        content={"| Sink | File |\n|---|---|\n| exec | a.rs |\n\n~~old~~\n\n- [x] done\n- [ ] todo"}
        query=""
      />,
    );
    expect(screen.getByRole("table")).toBeInTheDocument();
    expect(screen.getAllByRole("columnheader").map((c) => c.textContent)).toEqual(["Sink", "File"]);
    expect(screen.getByRole("cell", { name: "a.rs" })).toBeInTheDocument();
    expect(container.querySelector("del")?.textContent).toBe("old");
    const boxes = container.querySelectorAll('input[type="checkbox"]');
    expect(boxes).toHaveLength(2);
    boxes.forEach((b) => expect(b).toBeDisabled());
    expect(container.textContent).not.toContain("|---|");
  });

  test("search highlights matches inside table cells", () => {
    const { container } = render(
      <SearchableMarkdown
        content={"| Sink | File |\n|---|---|\n| exec_command | runner.rs |"}
        query="runner"
      />,
    );
    const marks = container.querySelectorAll("td mark[data-chat-search-match]");
    expect(marks).toHaveLength(1);
    expect(marks[0].textContent).toBe("runner");
  });

  test("links in a CVE AI briefing open externally", async () => {
    const detail: CveDetail = {
      item: {
        id: "CVE-2024-0001",
        severity: "HIGH",
        cvssScore: 8.1,
        description: "desc",
        published: null,
        modified: null,
        affectedProducts: [],
        references: [],
        cwes: [],
        epss: null,
        epssPercentile: null,
        knownExploited: false,
        ransomware: false,
      },
      raw: {},
      osv: null,
      enrichmentWarnings: [],
    };
    render(
      <CveDossier
        detail={detail}
        loading={false}
        aiReadiness="ready"
        onOpenUrl={vi.fn()}
        onGenerateBriefing={async () => "Patch per [vendor](https://vendor.example/fix)."}
      />,
    );
    await userEvent.click(screen.getByRole("button", { name: /briefing/i }));
    const link = await screen.findByRole("link", { name: "vendor" });
    expect(fireEvent.click(link)).toBe(false);
    expect(opener.openUrl).toHaveBeenCalledWith("https://vendor.example/fix");
  });
});
