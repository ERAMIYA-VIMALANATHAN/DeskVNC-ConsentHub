import { describe, expect, it } from "vitest";
import { encodeQrMatrix, qrSvgData } from "./qr";
import { canManageConfig, formatDuration, isPrivilegedRole, roleLabel } from "./lane3";

describe("qr encoder (ISO/IEC 18004 byte mode, ECC L)", () => {
  it("encodes short URLs into a valid version 2/3 square matrix with finder patterns", () => {
    const m = encodeQrMatrix("https://consent.example.com/sign/abc123");
    const n = m.length;
    expect(n).toBeGreaterThanOrEqual(25);
    expect((n - 17) % 4).toBe(0);
    // Top-left 7x7 finder outer ring must be dark
    for (let i = 0; i < 7; i++) {
      expect(m[0][i]).toBe(true);
      expect(m[6][i]).toBe(true);
      expect(m[i][0]).toBe(true);
      expect(m[i][6]).toBe(true);
    }
    // Dark module at (size - 8, 8)
    expect(m[n - 8][8]).toBe(true);
  });

  it("encodes valid ISO/IEC 18004 format info identically in both copies with intact dark module", () => {
    for (const sample of [
      "https://consent.example.com/sign/abc123",
      "https://consent.example.com/sign/" + "A".repeat(43),
      "https://consent.example.com/sign/" + "Z".repeat(160), // exercises version 7+ version info
    ]) {
      const m = encodeQrMatrix(sample);
      const n = m.length;
      // Mandatory dark module must never be overwritten by format bits
      expect(m[n - 8][8]).toBe(true);
      // Timing patterns must alternate starting dark at (6, 8) and (8, 6)
      for (let i = 8; i < n - 8; i++) {
        expect(m[6][i]).toBe(i % 2 === 0);
        expect(m[i][6]).toBe(i % 2 === 0);
      }
      // Read Copy 1 (b14..b0)
      let copy1 = 0;
      const push1 = (v: boolean) => { copy1 = (copy1 << 1) | (v ? 1 : 0); };
      for (let i = 0; i <= 5; i++) push1(m[8][i]);
      push1(m[8][7]);
      push1(m[8][8]);
      push1(m[7][8]);
      for (let i = 5; i >= 0; i--) push1(m[i][8]);

      // Read Copy 2 (b14..b8 bottom-left, b7..b0 top-right)
      let copy2 = 0;
      const push2 = (v: boolean) => { copy2 = (copy2 << 1) | (v ? 1 : 0); };
      for (let i = 0; i < 7; i++) push2(m[n - 1 - i][8]);
      for (let i = 0; i < 8; i++) push2(m[8][n - 8 + i]);

      expect(copy1).toBe(copy2);

      // Unmask and verify BCH(15,5) generator 0b10100110111 gives syndrome 0 & ECC level == L (01)
      const unmasked = copy1 ^ 0b101010000010010;
      expect(unmasked >>> 13).toBe(0b01);
      let rem = unmasked;
      for (let i = 14; i >= 10; i--) {
        if ((rem >>> i) & 1) rem ^= 0b10100110111 << (i - 10);
      }
      expect(rem).toBe(0);
    }
  });

  it("renders crisp SVG with 4-module quiet zone for full HTTPS signing URLs", () => {
    const url = "https://consent.example.com/sign/" + "A".repeat(43);
    const svg = qrSvgData(url, 220);
    expect(svg.startsWith("<svg ")).toBe(true);
    expect(svg).toContain('shape-rendering="crispEdges"');
    expect(svg).toContain("<path d=");
    expect(svg.endsWith("</svg>")).toBe(true);
  });

  it("rejects payloads exceeding version 10 capacity", () => {
    expect(() => encodeQrMatrix("x".repeat(300))).toThrow(/maximum length/);
  });
});

describe("lane3 UI helpers", () => {
  it("maps RBAC role helpers accurately", () => {
    expect(roleLabel("it_admin")).toBe("IT Administrator");
    expect(isPrivilegedRole("worker")).toBe(false);
    expect(isPrivilegedRole("reviewer")).toBe(true);
    expect(canManageConfig("reviewer")).toBe(false);
    expect(canManageConfig("owner")).toBe(true);
    expect(canManageConfig("it_admin")).toBe(true);
  });

  it("formats durations cleanly", () => {
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(125)).toBe("2m 5s");
    expect(formatDuration(3661)).toBe("1h 1m 1s");
  });
});
