// A minimal QR Code encoder: byte mode (UTF-8), versions 1 to 40, four error correction levels, SVG output.
// sdk/js/src/qr.ts is the source; sdk/widget/qr.js is compiled from it (`npm run build:widget-qr` in sdk/js, and CI
// checks that the two agree), so this file has no imports. Edit the .ts, never the .js. The layout follows
// ISO/IEC 18004; the tests decode the output with an independent decoder (jsQR) for every version and level.
// Per level: its two format bits, the error correction codewords per block and the number of blocks, by version
// (index 0 is unused). ISO/IEC 18004 table 9.
const LEVELS = {
    L: {
        format: 1,
        perBlock: [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
        blocks: [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    },
    M: {
        format: 0,
        perBlock: [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
        blocks: [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    },
    Q: {
        format: 3,
        perBlock: [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
        blocks: [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    },
    H: {
        format: 2,
        perBlock: [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
        blocks: [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
    },
};
const MAX_VERSION = 40;
/** Encodes `text` (as UTF-8) and returns the module matrix, `true` for a dark module. Throws if it does not fit. */
export function qrEncode(text, ecc = "M") {
    const bytes = new TextEncoder().encode(text);
    const version = smallestVersion(bytes.length, ecc);
    const codewords = interleaveWithEcc(dataCodewords(bytes, version, ecc), version, ecc);
    return drawMatrix(codewords, version, ecc);
}
/**
 * The QR code as an SVG string: dark modules in `dark` on a `light` background, with a quiet zone of `border`
 * modules (the specification asks for 4). Scanners expect dark on light, so keep the defaults unless you must not.
 */
export function qrSvg(text, options = {}) {
    const { ecc = "M", border = 4, dark = "#000", light = "#fff" } = options;
    for (const color of [dark, light]) {
        if (!/^[#a-zA-Z0-9(),.% -]+$/.test(color))
            throw new RangeError("not a CSS colour: " + color);
    }
    if (!Number.isInteger(border) || border < 0)
        throw new RangeError("border must be a whole number of modules");
    const modules = qrEncode(text, ecc);
    const size = modules.length + 2 * border;
    let path = "";
    modules.forEach((row, y) => {
        for (let x = 0; x < row.length; x++) {
            if (!row[x])
                continue;
            let end = x;
            while (end + 1 < row.length && row[end + 1])
                end++;
            path += `M${x + border},${y + border}h${end - x + 1}v1h-${end - x + 1}z`;
            x = end;
        }
    });
    return (`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges">` +
        `<rect width="${size}" height="${size}" fill="${light}"/><path d="${path}" fill="${dark}"/></svg>`);
}
// ---- Choosing the version and building the data codewords --------------------------------------------------------
function rawDataModules(version) {
    let modules = (16 * version + 128) * version + 64;
    if (version >= 2) {
        const aligns = Math.floor(version / 7) + 2;
        modules -= (25 * aligns - 10) * aligns - 55;
        if (version >= 7)
            modules -= 36; // the two version information blocks
    }
    return modules;
}
function dataCapacity(version, ecc) {
    const level = LEVELS[ecc];
    return Math.floor(rawDataModules(version) / 8) - level.perBlock[version] * level.blocks[version];
}
function smallestVersion(byteCount, ecc) {
    for (let version = 1; version <= MAX_VERSION; version++) {
        const countBits = version < 10 ? 8 : 16;
        if (4 + countBits + 8 * byteCount <= 8 * dataCapacity(version, ecc))
            return version;
    }
    throw new RangeError(`${byteCount} bytes do not fit in a QR code at error correction level ${ecc}`);
}
function dataCodewords(bytes, version, ecc) {
    const bits = [];
    const put = (value, count) => {
        for (let i = count - 1; i >= 0; i--)
            bits.push((value >>> i) & 1);
    };
    put(0b0100, 4); // byte mode
    put(bytes.length, version < 10 ? 8 : 16);
    bytes.forEach((b) => put(b, 8));
    const capacityBits = 8 * dataCapacity(version, ecc);
    put(0, Math.min(4, capacityBits - bits.length)); // terminator
    put(0, (8 - (bits.length % 8)) % 8);
    const words = [];
    for (let i = 0; i < bits.length; i += 8)
        words.push(parseInt(bits.slice(i, i + 8).join(""), 2));
    for (let pad = 0xec; words.length < capacityBits / 8; pad ^= 0xec ^ 0x11)
        words.push(pad);
    return words;
}
// ---- Error correction: Reed-Solomon over GF(2^8) with the polynomial 0x11D -----------------------------------------
function gfMultiply(x, y) {
    let z = 0;
    for (let i = 7; i >= 0; i--) {
        z = (z << 1) ^ ((z >>> 7) * 0x11d);
        z ^= ((y >>> i) & 1) * x;
    }
    return z;
}
/** The coefficients (without the leading 1) of the product of (x - 2^i) for i below `degree`. */
function rsDivisor(degree) {
    const result = new Array(degree).fill(0);
    result[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i++) {
        for (let j = 0; j < degree; j++) {
            result[j] = gfMultiply(result[j], root);
            if (j + 1 < degree)
                result[j] ^= result[j + 1];
        }
        root = gfMultiply(root, 2);
    }
    return result;
}
function rsRemainder(data, divisor) {
    const result = divisor.map(() => 0);
    for (const b of data) {
        const factor = b ^ result.shift();
        result.push(0);
        divisor.forEach((coefficient, i) => (result[i] ^= gfMultiply(coefficient, factor)));
    }
    return result;
}
/** Splits the data into blocks, appends each block's error correction and interleaves them (ISO/IEC 18004 7.6). */
function interleaveWithEcc(data, version, ecc) {
    const { perBlock, blocks: blockCounts } = LEVELS[ecc];
    const blockCount = blockCounts[version];
    const eccLength = perBlock[version];
    const rawWords = Math.floor(rawDataModules(version) / 8);
    const shortBlocks = blockCount - (rawWords % blockCount);
    const shortLength = Math.floor(rawWords / blockCount);
    const divisor = rsDivisor(eccLength);
    const blocks = [];
    for (let i = 0, k = 0; i < blockCount; i++) {
        const dataLength = shortLength - eccLength + (i < shortBlocks ? 0 : 1);
        const block = data.slice(k, k + dataLength);
        k += dataLength;
        const eccWords = rsRemainder(block, divisor);
        if (i < shortBlocks)
            block.push(0); // a gap, so that all blocks are equally long; skipped below
        blocks.push(block.concat(eccWords));
    }
    const result = [];
    for (let i = 0; i < blocks[0].length; i++) {
        blocks.forEach((block, j) => {
            if (i !== shortLength - eccLength || j >= shortBlocks)
                result.push(block[i]);
        });
    }
    return result;
}
// ---- Drawing the matrix ------------------------------------------------------------------------------------------------
function bit(value, index) {
    return ((value >>> index) & 1) !== 0;
}
class Canvas {
    version;
    size;
    modules;
    reserved;
    constructor(version) {
        this.version = version;
        this.size = version * 4 + 17;
        this.modules = Array.from({ length: this.size }, () => new Array(this.size).fill(false));
        this.reserved = Array.from({ length: this.size }, () => new Array(this.size).fill(false));
    }
    /** Sets a module that belongs to a function pattern (not data), so that masking leaves it alone. */
    setFunction(x, y, dark) {
        this.modules[y][x] = dark;
        this.reserved[y][x] = true;
    }
    drawFunctionPatterns() {
        const { size, version } = this;
        for (let i = 0; i < size; i++) {
            this.setFunction(6, i, i % 2 === 0);
            this.setFunction(i, 6, i % 2 === 0);
        }
        for (const [x, y] of [[3, 3], [size - 4, 3], [3, size - 4]])
            this.drawFinder(x, y);
        const positions = alignmentPositions(version);
        positions.forEach((x, i) => positions.forEach((y, j) => {
            const overlapsFinder = (i === 0 && j === 0) || (i === 0 && j === positions.length - 1) || (i === positions.length - 1 && j === 0);
            if (!overlapsFinder)
                this.drawAlignment(x, y);
        }));
        this.drawFormat(0, 0); // reserves the format areas; the real bits come after masking
        this.drawVersion();
    }
    drawFinder(cx, cy) {
        for (let dy = -4; dy <= 4; dy++) {
            for (let dx = -4; dx <= 4; dx++) {
                const distance = Math.max(Math.abs(dx), Math.abs(dy));
                const x = cx + dx;
                const y = cy + dy;
                if (x >= 0 && x < this.size && y >= 0 && y < this.size)
                    this.setFunction(x, y, distance !== 2 && distance !== 4);
            }
        }
    }
    drawAlignment(cx, cy) {
        for (let dy = -2; dy <= 2; dy++) {
            for (let dx = -2; dx <= 2; dx++)
                this.setFunction(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
    }
    /** The 15 format bits: two error correction bits and three mask bits, protected by a BCH code (ISO/IEC 18004 7.9). */
    drawFormat(formatBits, mask) {
        const data = (formatBits << 3) | mask;
        let remainder = data;
        for (let i = 0; i < 10; i++)
            remainder = (remainder << 1) ^ ((remainder >>> 9) * 0x537);
        const bits = ((data << 10) | remainder) ^ 0x5412;
        const { size } = this;
        for (let i = 0; i <= 5; i++)
            this.setFunction(8, i, bit(bits, i));
        this.setFunction(8, 7, bit(bits, 6));
        this.setFunction(8, 8, bit(bits, 7));
        this.setFunction(7, 8, bit(bits, 8));
        for (let i = 9; i < 15; i++)
            this.setFunction(14 - i, 8, bit(bits, i));
        for (let i = 0; i < 8; i++)
            this.setFunction(size - 1 - i, 8, bit(bits, i));
        for (let i = 8; i < 15; i++)
            this.setFunction(8, size - 15 + i, bit(bits, i));
        this.setFunction(8, size - 8, true); // the one always-dark module
    }
    drawVersion() {
        if (this.version < 7)
            return;
        let remainder = this.version;
        for (let i = 0; i < 12; i++)
            remainder = (remainder << 1) ^ ((remainder >>> 11) * 0x1f25);
        const bits = (this.version << 12) | remainder;
        for (let i = 0; i < 18; i++) {
            const a = this.size - 11 + (i % 3);
            const b = Math.floor(i / 3);
            this.setFunction(a, b, bit(bits, i));
            this.setFunction(b, a, bit(bits, i));
        }
    }
    /** Places the codewords in the zigzag order of ISO/IEC 18004 7.7.3, skipping the function patterns. */
    drawCodewords(codewords) {
        const { size } = this;
        let i = 0;
        for (let right = size - 1; right >= 1; right -= 2) {
            if (right === 6)
                right = 5; // the vertical timing pattern is not a column pair
            for (let vert = 0; vert < size; vert++) {
                for (let j = 0; j < 2; j++) {
                    const x = right - j;
                    const y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
                    if (!this.reserved[y][x] && i < codewords.length * 8) {
                        this.modules[y][x] = bit(codewords[i >>> 3], 7 - (i & 7));
                        i++;
                    }
                }
            }
        }
    }
    /** Flips the data modules where the mask pattern says so; applying it twice undoes it. */
    applyMask(mask) {
        for (let y = 0; y < this.size; y++) {
            for (let x = 0; x < this.size; x++) {
                if (!this.reserved[y][x] && maskFlips(mask, x, y))
                    this.modules[y][x] = !this.modules[y][x];
            }
        }
    }
}
function alignmentPositions(version) {
    if (version === 1)
        return [];
    const count = Math.floor(version / 7) + 2;
    // The spacing is the even number that spreads the patterns most evenly; version 32 is the one exception.
    const step = version === 32 ? 26 : Math.ceil((version * 4 + 4) / (count * 2 - 2)) * 2;
    const positions = [6];
    for (let position = version * 4 + 10; positions.length < count; position -= step)
        positions.splice(1, 0, position);
    return positions;
}
function maskFlips(mask, x, y) {
    switch (mask) {
        case 0: return (x + y) % 2 === 0;
        case 1: return y % 2 === 0;
        case 2: return x % 3 === 0;
        case 3: return (x + y) % 3 === 0;
        case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
        case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
        case 6: return ((((x * y) % 2) + ((x * y) % 3)) % 2) === 0;
        default: return ((((x + y) % 2) + ((x * y) % 3)) % 2) === 0;
    }
}
function drawMatrix(codewords, version, ecc) {
    const canvas = new Canvas(version);
    canvas.drawFunctionPatterns();
    canvas.drawCodewords(codewords);
    // Any mask gives a valid code; the one with the lowest penalty is the easiest to scan.
    let best = 0;
    let bestPenalty = Infinity;
    for (let mask = 0; mask < 8; mask++) {
        canvas.applyMask(mask);
        const penalty = penaltyScore(canvas.modules);
        if (penalty < bestPenalty) {
            best = mask;
            bestPenalty = penalty;
        }
        canvas.applyMask(mask);
    }
    canvas.applyMask(best);
    canvas.drawFormat(LEVELS[ecc].format, best);
    return canvas.modules;
}
// ---- Choosing the mask: the four penalty rules of ISO/IEC 18004 7.8.3 ------------------------------------------------
function penaltyScore(modules) {
    const size = modules.length;
    const at = (x, y) => modules[y][x];
    let score = 0;
    const lines = [];
    for (let i = 0; i < size; i++) {
        lines.push(modules[i]);
        lines.push(modules.map((row) => row[i]));
    }
    for (const line of lines) {
        // Rule 1: runs of five or more equal modules.
        let run = 1;
        for (let i = 1; i <= size; i++) {
            if (i < size && line[i] === line[i - 1]) {
                run++;
                continue;
            }
            if (run >= 5)
                score += 3 + (run - 5);
            run = 1;
        }
        // Rule 3: the finder-like pattern 1:1:3:1:1 with four light modules on one side.
        for (let i = 0; i + 11 <= size; i++) {
            const window = line.slice(i, i + 11).map((dark) => (dark ? "1" : "0")).join("");
            if (window === "10111010000" || window === "00001011101")
                score += 40;
        }
    }
    // Rule 2: 2x2 blocks of one colour.
    for (let y = 0; y + 1 < size; y++) {
        for (let x = 0; x + 1 < size; x++) {
            const color = at(x, y);
            if (color === at(x + 1, y) && color === at(x, y + 1) && color === at(x + 1, y + 1))
                score += 3;
        }
    }
    // Rule 4: how far the share of dark modules is from half.
    const dark = modules.reduce((sum, row) => sum + row.filter(Boolean).length, 0);
    const total = size * size;
    score += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10;
    return score;
}
