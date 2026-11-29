import assert from "node:assert/strict";
import { test } from "node:test";
import jsQRModule from "jsqr";
import { buildDeepLink } from "../../src/link.js";
import { qrEncode, qrSvg, type EccLevel } from "../../src/qr.js";
import { REGISTRY } from "../helpers.js";

// jsQR is an independent decoder (it shares no code with the encoder), used here as the test oracle. Its types say
// `export default`, its CommonJS build exports the function itself.
const jsQR = jsQRModule as unknown as typeof jsQRModule.default;

const SCALE = 3;

/** Draws dark modules (a list of [x, y]) as black on white, `size` modules square, and decodes the picture. */
function decodePicture(dark: Set<string>, size: number): string | undefined {
  const side = size * SCALE;
  const pixels = new Uint8ClampedArray(side * side * 4).fill(255);
  for (let py = 0; py < side; py++) {
    for (let px = 0; px < side; px++) {
      if (dark.has(`${Math.floor(px / SCALE)},${Math.floor(py / SCALE)}`)) pixels.fill(0, (py * side + px) * 4, (py * side + px) * 4 + 3);
    }
  }
  return jsQR(pixels, side, side, { inversionAttempts: "dontInvert" })?.data;
}

function decodeMatrix(modules: boolean[][], border = 4): string | undefined {
  const dark = new Set<string>();
  modules.forEach((row, y) => row.forEach((on, x) => on && dark.add(`${x + border},${y + border}`)));
  return decodePicture(dark, modules.length + 2 * border);
}

/** Reads the SVG the way a renderer would: the `M x,y h n v1 h-n z` rectangles of its path are the dark modules. */
function decodeSvg(svg: string): string | undefined {
  const size = Number(/viewBox="0 0 (\d+) \1"/.exec(svg)?.[1]);
  const dark = new Set<string>();
  for (const [, x, y, length] of svg.matchAll(/M(\d+),(\d+)h(\d+)v1h-\3z/g)) {
    for (let i = 0; i < Number(length); i++) dark.add(`${Number(x) + i},${y}`);
  }
  return decodePicture(dark, size);
}

const LINKS = [
  buildDeepLink(REGISTRY, 1n),
  buildDeepLink("dmkut-c3777-77776-qaaaq-cai", 4611686018427387904n),
  buildDeepLink("dmkut-c3777-77776-qaaaq-cai", 9223372036854775807n),
];

test("the SVG of a request link decodes back to the link", () => {
  for (const link of LINKS) assert.equal(decodeSvg(qrSvg(link)), link);
});

test("the matrix of a request link decodes back to the link at every error correction level", () => {
  for (const ecc of ["L", "M", "Q", "H"] as EccLevel[]) {
    for (const link of LINKS) assert.equal(decodeMatrix(qrEncode(link, ecc)), link, `${ecc} ${link}`);
  }
});

test("a request link fits version 5 at level M, 37 modules plus the border in the SVG", () => {
  const modules = qrEncode(LINKS[2], "M");
  assert.equal(modules.length, 4 * 5 + 17);
  assert.match(qrSvg(LINKS[2]), /viewBox="0 0 45 45"/);
});

// Every version and level, each filled to its capacity, so that a wrong table entry (blocks, error correction
// codewords), alignment position or version information block shows up as a code the decoder cannot read.
const CAPACITY_BYTES: Record<EccLevel, number[]> = {
  // Byte-mode capacity of versions 1 to 40 (ISO/IEC 18004 table 7).
  L: [17, 32, 53, 78, 106, 134, 154, 192, 230, 271, 321, 367, 425, 458, 520, 586, 644, 718, 792, 858, 929, 1003, 1091, 1171, 1273, 1367, 1465, 1528, 1628, 1732, 1840, 1952, 2068, 2188, 2303, 2431, 2563, 2699, 2809, 2953],
  M: [14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666, 711, 779, 857, 911, 997, 1059, 1125, 1190, 1264, 1370, 1452, 1538, 1628, 1722, 1809, 1911, 1989, 2099, 2213, 2331],
  Q: [11, 20, 32, 46, 60, 74, 86, 108, 130, 151, 177, 203, 241, 258, 292, 322, 364, 394, 442, 482, 509, 565, 611, 661, 715, 751, 805, 868, 908, 982, 1030, 1112, 1168, 1228, 1283, 1351, 1423, 1499, 1579, 1663],
  H: [7, 14, 24, 34, 44, 58, 64, 84, 98, 119, 137, 155, 177, 194, 220, 250, 280, 310, 338, 382, 403, 439, 461, 511, 535, 593, 625, 658, 698, 742, 790, 842, 898, 958, 983, 1051, 1093, 1139, 1219, 1273],
};

function payload(length: number, seed: number): string {
  // Printable ASCII, pseudo-random, so that every module pattern occurs.
  let state = seed;
  return Array.from({ length }, () => {
    state = (state * 1103515245 + 12345) & 0x7fffffff;
    return String.fromCharCode(32 + (state >> 8) % 95);
  }).join("");
}

// jsQR's own table has a typo for version 23 (alignment pattern centre 74; ISO/IEC 18004 says 78), so it cannot read a
// correct version 23 code. The alignment test below covers that version's layout instead.
const JSQR_CANNOT_READ_VERSION = 23;

test("every version and error correction level encodes to a code a decoder reads, at its full capacity", () => {
  for (const ecc of ["L", "M", "Q", "H"] as EccLevel[]) {
    CAPACITY_BYTES[ecc].forEach((capacity, index) => {
      const version = index + 1;
      const text = payload(capacity, version * 7 + ecc.charCodeAt(0));
      const modules = qrEncode(text, ecc);
      assert.equal(modules.length, 4 * version + 17, `size of version ${version} ${ecc}`);
      if (version !== JSQR_CANNOT_READ_VERSION) assert.equal(decodeMatrix(modules), text, `version ${version} ${ecc}`);
    });
  }
});

// The centres after the first (which is always 6), ISO/IEC 18004 table E.1.
const ALIGNMENT_CENTERS: Record<number, number[]> = {
  2: [18], 3: [22], 4: [26], 5: [30], 6: [34], 7: [22, 38], 8: [24, 42], 9: [26, 46], 10: [28, 50], 11: [30, 54], 12: [32, 58], 13: [34, 62],
  14: [26, 46, 66], 15: [26, 48, 70], 16: [26, 50, 74], 17: [30, 54, 78], 18: [30, 56, 82], 19: [30, 58, 86], 20: [34, 62, 90], 21: [28, 50, 72, 94],
  22: [26, 50, 74, 98], 23: [30, 54, 78, 102], 24: [28, 54, 80, 106], 25: [32, 58, 84, 110], 26: [30, 58, 86, 114], 27: [34, 62, 90, 118],
  28: [26, 50, 74, 98, 122], 29: [30, 54, 78, 102, 126], 30: [26, 52, 78, 104, 130], 31: [30, 56, 82, 108, 134], 32: [34, 60, 86, 112, 138],
  33: [30, 58, 86, 114, 142], 34: [34, 62, 90, 118, 146], 35: [30, 54, 78, 102, 126, 150], 36: [24, 50, 76, 102, 128, 154], 37: [28, 54, 80, 106, 132, 158],
  38: [32, 58, 84, 110, 136, 162], 39: [26, 54, 82, 110, 138, 166], 40: [30, 58, 86, 114, 142, 170],
};

test("the alignment patterns are where ISO/IEC 18004 puts them, in every version", () => {
  for (const [versionText, rest] of Object.entries(ALIGNMENT_CENTERS)) {
    const version = Number(versionText);
    const modules = qrEncode("x".repeat(CAPACITY_BYTES.L[version - 1]), "L");
    assert.equal(modules.length, 4 * version + 17);
    const centers = [6, ...rest];
    const last = centers.length - 1;
    centers.forEach((cx, i) =>
      centers.forEach((cy, j) => {
        if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return; // those are finder patterns
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            const ring = Math.max(Math.abs(dx), Math.abs(dy));
            assert.equal(modules[cy + dy][cx + dx], ring !== 1, `version ${version} centre ${cx},${cy} offset ${dx},${dy}`);
          }
        }
      }),
    );
  }
});

test("one byte more than the capacity moves to the next version", () => {
  assert.equal(qrEncode(payload(CAPACITY_BYTES.M[5], 1), "M").length, 4 * 6 + 17);
  assert.equal(qrEncode(payload(CAPACITY_BYTES.M[5] + 1, 1), "M").length, 4 * 7 + 17);
  assert.equal(qrEncode(payload(CAPACITY_BYTES.M[8] + 1, 1), "M").length, 4 * 10 + 17); // the character count grows to 16 bits
});

test("text that does not fit in version 40 is refused", () => {
  assert.throws(() => qrEncode(payload(CAPACITY_BYTES.L[39] + 1, 3), "L"), RangeError);
});

test("UTF-8 text decodes back", () => {
  const text = "Zoë 護照 ipp://request?c=a";
  assert.equal(decodeMatrix(qrEncode(text)), text);
});

test("the quiet zone, colours and size of the SVG", () => {
  const svg = qrSvg("x", { border: 2, dark: "#111", light: "rgb(250, 250, 250)" });
  assert.match(svg, /viewBox="0 0 25 25"/); // version 1 is 21 modules
  assert.match(svg, /fill="#111"/);
  assert.match(svg, /fill="rgb\(250, 250, 250\)"/);
  assert.ok(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'));
  assert.equal(decodeSvg(qrSvg("x", { border: 0 })), "x");
});

test("a colour that could break out of the SVG is refused", () => {
  assert.throws(() => qrSvg("x", { dark: '"/><script>' }), RangeError);
  assert.throws(() => qrSvg("x", { light: "red;stroke:blue" }), RangeError);
  assert.throws(() => qrSvg("x", { border: -1 }), RangeError);
  assert.throws(() => qrSvg("x", { border: 1.5 }), RangeError);
});
