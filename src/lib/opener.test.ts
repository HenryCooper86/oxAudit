import { describe, expect, test } from "vitest";
import { safeUrlScheme } from "./opener";

describe("safeUrlScheme", () => {
  test.each([
    ["https://example.com/advisory", "https:"],
    ["http://example.com/advisory", "http:"],
    ["mailto:security@example.com", "mailto:"],
  ])("allows %s", (url, scheme) => {
    expect(safeUrlScheme(url)).toBe(scheme);
  });

  test.each([
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "custom://run",
    "file:///etc/passwd",
    "about:blank",
    "relative/path",
    "",
  ])("refuses %j", (url) => {
    expect(safeUrlScheme(url)).toBeNull();
  });
});
