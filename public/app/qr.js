// Zero-dependency local QR Code SVG generator (Byte mode, ECC Level M, Versions 1..10).
// Keeps all Solana Pay URIs strictly on-device with zero third-party image requests.

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(ecCount) {
  let poly = [1];
  for (let i = 0; i < ecCount; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsEncode(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(data.length + ecCount);
  res.set(data, 0);
  for (let i = 0; i < data.length; i += 1) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j += 1) {
        res[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return res.slice(data.length);
}

// Version specs for ECC Level M: [totalDataBytes, ecPerBlock, blocksG1, dataG1, blocksG2, dataG2]
const VERSION_M = {
  1:  [16,  10, 1, 16, 0, 0],
  2:  [28,  16, 1, 28, 0, 0],
  3:  [44,  26, 1, 44, 0, 0],
  4:  [64,  18, 2, 32, 0, 0],
  5:  [86,  24, 2, 43, 0, 0],
  6:  [108, 16, 4, 27, 0, 0],
  7:  [124, 18, 4, 31, 0, 0],
  8:  [154, 22, 2, 38, 2, 39],
  9:  [182, 22, 3, 36, 2, 37],
  10: [216, 26, 4, 43, 1, 44],
};

const ALIGNMENT_CENTERS = {
  1: [],
  2: [6, 18],
  3: [6, 22],
  4: [6, 26],
  5: [6, 30],
  6: [6, 34],
  7: [6, 22, 38],
  8: [6, 24, 42],
  9: [6, 26, 46],
  10: [6, 28, 50],
};

// Precomputed 15-bit format strings for ECC M (00) and masks 0..7
const FORMAT_M = [
  0x5412, 0x5125, 0x5e7c, 0x5b4b,
  0x45f9, 0x40ce, 0x4f97, 0x4aa0,
];

// Precomputed 18-bit version strings for versions 7..10
const VERSION_INFO = {
  7: 0x07c94,
  8: 0x085bc,
  9: 0x09a99,
  10: 0x0a4d3,
};

function selectVersion(byteLen) {
  for (let v = 1; v <= 10; v += 1) {
    const countBits = v <= 9 ? 8 : 16;
    const overheadBits = 4 + countBits;
    const capacityBits = VERSION_M[v][0] * 8;
    if (overheadBits + byteLen * 8 <= capacityBits) return v;
  }
  throw new Error('Payload exceeds QR version 10 ECC-M capacity');
}

function buildCodewords(bytes, version) {
  const [totalData, ecPerBlock, b1, d1, b2, d2] = VERSION_M[version];
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);

  const maxBits = totalData * 8;
  const termLen = Math.min(4, maxBits - bits.length);
  pushBits(0, termLen);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataBytes = new Uint8Array(totalData);
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j += 1) v = (v << 1) | bits[i + j];
    dataBytes[i >> 3] = v;
  }
  const padBytes = [0xec, 0x11];
  let idx = bits.length >> 3;
  let padIdx = 0;
  while (idx < totalData) {
    dataBytes[idx++] = padBytes[padIdx];
    padIdx ^= 1;
  }

  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let i = 0; i < b1; i += 1) {
    const blk = dataBytes.subarray(offset, offset + d1);
    dataBlocks.push(blk);
    ecBlocks.push(rsEncode(blk, ecPerBlock));
    offset += d1;
  }
  for (let i = 0; i < b2; i += 1) {
    const blk = dataBytes.subarray(offset, offset + d2);
    dataBlocks.push(blk);
    ecBlocks.push(rsEncode(blk, ecPerBlock));
    offset += d2;
  }

  const out = [];
  const maxD = Math.max(d1, d2);
  for (let i = 0; i < maxD; i += 1) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i += 1) {
    for (const ec of ecBlocks) {
      out.push(ec[i]);
    }
  }
  return out;
}

function createMatrix(version) {
  const size = version * 4 + 17;
  const grid = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const reserved = Array.from({ length: size }, () => new Uint8Array(size));

  const setFixed = (r, c, val) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      grid[r][c] = val ? 1 : 0;
      reserved[r][c] = 1;
    }
  };

  const drawFinder = (top, left) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const inBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFixed(r, c, inOuter && (inBorder || inCenter) ? 1 : 0);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i += 1) {
    setFixed(6, i, i % 2 === 0 ? 1 : 0);
    setFixed(i, 6, i % 2 === 0 ? 1 : 0);
  }

  const centers = ALIGNMENT_CENTERS[version];
  for (const cr of centers) {
    for (const cc of centers) {
      if (reserved[cr][cc]) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const onEdge = Math.abs(dr) === 2 || Math.abs(dc) === 2;
          setFixed(cr + dr, cc + dc, onEdge || (dr === 0 && dc === 0) ? 1 : 0);
        }
      }
    }
  }

  // Reserve format info & dark module
  for (let i = 0; i < 9; i += 1) {
    if (i !== 6) {
      reserved[8][i] = 1;
      reserved[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    reserved[8][size - 1 - i] = 1;
    reserved[size - 1 - i][8] = 1;
  }
  setFixed(size - 8, 8, 1);

  if (version >= 7) {
    const vBits = VERSION_INFO[version];
    for (let i = 0; i < 18; i += 1) {
      const bit = (vBits >>> i) & 1;
      const a = Math.floor(i / 3);
      const b = i % 3;
      setFixed(a, size - 11 + b, bit);
      setFixed(size - 11 + b, a, bit);
    }
  }

  return { size, grid, reserved };
}

function placeData(matrix, codewords) {
  const { size, grid, reserved } = matrix;
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let dirUp = true;

  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col -= 1;
    for (let i = 0; i < size; i += 1) {
      const r = dirUp ? size - 1 - i : i;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = col - dx;
        if (reserved[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          const byte = codewords[bitIdx >> 3];
          bit = (byte >>> (7 - (bitIdx & 7))) & 1;
          bitIdx += 1;
        }
        grid[r][c] = bit;
      }
    }
    dirUp = !dirUp;
  }
}

const MASK_FN = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

function applyMaskAndFormat(baseGrid, reserved, size, maskId) {
  const g = baseGrid.map((row) => Int8Array.from(row));
  const fn = MASK_FN[maskId];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (!reserved[r][c] && fn(r, c)) g[r][c] ^= 1;
    }
  }

  const fmt = FORMAT_M[maskId];
  const coords1 = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5],
    [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  const coords2 = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8], [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5], [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ];
  for (let i = 0; i < 15; i += 1) {
    const bit = (fmt >>> (14 - i)) & 1;
    g[coords1[i][0]][coords1[i][1]] = bit;
    g[coords2[i][0]][coords2[i][1]] = bit;
  }
  return g;
}

function penaltyScore(grid, size) {
  let score = 0;
  for (let r = 0; r < size; r += 1) {
    let runColor = grid[r][0];
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      if (grid[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = grid[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c += 1) {
    let runColor = grid[0][c];
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      if (grid[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = grid[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        score += 3;
      }
    }
  }
  return score;
}

export function generateQrMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  const version = selectVersion(bytes.length);
  const codewords = buildCodewords(bytes, version);
  const matrix = createMatrix(version);
  placeData(matrix, codewords);

  let bestGrid = null;
  let bestScore = Infinity;
  for (let m = 0; m < 8; m += 1) {
    const candidate = applyMaskAndFormat(matrix.grid, matrix.reserved, matrix.size, m);
    const s = penaltyScore(candidate, matrix.size);
    if (s < bestScore) {
      bestScore = s;
      bestGrid = candidate;
    }
  }
  return { version, size: matrix.size, modules: bestGrid };
}

export function renderQrSvg(text, opts = {}) {
  const quiet = opts.quiet ?? 4;
  const fg = opts.fg ?? '#0a0d14';
  const bg = opts.bg ?? '#f4f7fb';
  const { size, modules } = generateQrMatrix(text);
  const total = size + quiet * 2;
  let d = '';
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r][c] === 1) {
        d += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" role="img" aria-label="Solana Pay QR code" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="${bg}"/><path d="${d}" fill="${fg}"/></svg>`;
}
