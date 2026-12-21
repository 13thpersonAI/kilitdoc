/**
 * Sıfır bağımlılıklı saf TypeScript ISO/IEC 18004 QR Kod Matrisi Üreteci.
 *
 * - Node.js API'si kullanmaz; hem `src/core/` hem de `src/ui/` tarafından doğrudan kullanılabilir.
 * - Byte modu (`0100`), ECC Seviyesi **M**, GF(256) (`0x11D`) Reed-Solomon kodlama,
 *   8 maske ceza değerlendirmesi ve BCH(15,5) (`0x5412` XOR) format bilgisi uygular.
 * - Sürüm 1 (21x21, <=14B) .. Sürüm 5 (37x37, <=84B) otomatik seçimini destekler.
 */

export interface QrMatrixResult {
  readonly version: number;
  readonly size: number;
  readonly modules: boolean[][];
}

interface QrVersionSpec {
  readonly version: number;
  readonly size: number;
  readonly maxBytes: number;
  readonly dataCodewords: number;
  readonly numBlocks: number;
  readonly dataPerBlock: number;
  readonly ecPerBlock: number;
  readonly alignmentCoords: ReadonlyArray<number>;
}

/**
 * ISO/IEC 18004 Tablo 7 & Tablo 9 — ECC Seviye M (Byte Modu) parametreleri.
 */
const QR_VERSION_SPECS: ReadonlyArray<QrVersionSpec> = [
  {
    version: 1,
    size: 21,
    maxBytes: 14,
    dataCodewords: 16,
    numBlocks: 1,
    dataPerBlock: 16,
    ecPerBlock: 10,
    alignmentCoords: [],
  },
  {
    version: 2,
    size: 25,
    maxBytes: 26,
    dataCodewords: 28,
    numBlocks: 1,
    dataPerBlock: 28,
    ecPerBlock: 16,
    alignmentCoords: [6, 18],
  },
  {
    version: 3,
    size: 29,
    maxBytes: 42,
    dataCodewords: 44,
    numBlocks: 1,
    dataPerBlock: 44,
    ecPerBlock: 26,
    alignmentCoords: [6, 22],
  },
  {
    version: 4,
    size: 33,
    maxBytes: 62,
    dataCodewords: 64,
    numBlocks: 2,
    dataPerBlock: 32,
    ecPerBlock: 18,
    alignmentCoords: [6, 26],
  },
  {
    version: 5,
    size: 37,
    maxBytes: 84,
    dataCodewords: 86,
    numBlocks: 2,
    dataPerBlock: 43,
    ecPerBlock: 24,
    alignmentCoords: [6, 30],
  },
];

// ECC Seviyesi M format göstergesi: 00 (ISO/IEC 18004 Tablo 25)
const ECC_LEVEL_M_FORMAT_BITS = 0;

function gfMul(a: number, b: number): number {
  let result = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i += 1) {
    if ((y & 1) !== 0) {
      result ^= x;
    }
    const carry = x & 0x80;
    x = (x << 1) & 0xff;
    if (carry !== 0) {
      x ^= 0x1d; // GF(256) ilkel polinomu: 0x11D
    }
    y >>>= 1;
  }
  return result;
}

function buildReedSolomonGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  let root = 1;

  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    for (let j = 0; j < poly.length; j += 1) {
      const coeff = poly[j] ?? 0;
      next[j] = (next[j] ?? 0) ^ coeff;
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(coeff, root);
    }
    poly = next;
    root = gfMul(root, 2);
  }

  return poly.subarray(1);
}

function computeReedSolomonRemainder(
  data: Uint8Array,
  generator: Uint8Array,
): Uint8Array {
  const degree = generator.length;
  const remainder = new Uint8Array(degree);

  for (let i = 0; i < data.length; i += 1) {
    const factor = (data[i] ?? 0) ^ (remainder[0] ?? 0);
    for (let j = 0; j < degree - 1; j += 1) {
      remainder[j] = remainder[j + 1] ?? 0;
    }
    remainder[degree - 1] = 0;

    for (let j = 0; j < degree; j += 1) {
      remainder[j] = (remainder[j] ?? 0) ^ gfMul(generator[j] ?? 0, factor);
    }
  }

  return remainder;
}

function encodeByteModeDataCodewords(
  payload: Uint8Array,
  spec: QrVersionSpec,
): Uint8Array {
  const bits: number[] = [];

  try {
    const pushBits = (value: number, bitCount: number): void => {
      for (let i = bitCount - 1; i >= 0; i -= 1) {
        bits.push((value >>> i) & 1);
      }
    };

    // Byte modu göstergesi (0100) + 8-bit uzunluk (V1..V9)
    pushBits(0b0100, 4);
    pushBits(payload.length, 8);

    for (let i = 0; i < payload.length; i += 1) {
      pushBits(payload[i] ?? 0, 8);
    }

    const capacityBits = spec.dataCodewords * 8;
    const terminatorLength = Math.min(4, capacityBits - bits.length);
    for (let i = 0; i < terminatorLength; i += 1) {
      bits.push(0);
    }

    while (bits.length % 8 !== 0) {
      bits.push(0);
    }

    const codewords = new Uint8Array(spec.dataCodewords);
    const byteCount = bits.length / 8;
    for (let i = 0; i < byteCount; i += 1) {
      let byteVal = 0;
      for (let b = 0; b < 8; b += 1) {
        byteVal = (byteVal << 1) | (bits[i * 8 + b] ?? 0);
      }
      codewords[i] = byteVal;
    }

    let padToggle = 0;
    for (let i = byteCount; i < spec.dataCodewords; i += 1) {
      codewords[i] = padToggle === 0 ? 0xec : 0x11;
      padToggle ^= 1;
    }

    return codewords;
  } finally {
    bits.fill(0);
  }
}

function buildInterleavedCodewords(
  dataCodewords: Uint8Array,
  spec: QrVersionSpec,
): Uint8Array {
  const generator = buildReedSolomonGenerator(spec.ecPerBlock);
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];

  try {
    for (let b = 0; b < spec.numBlocks; b += 1) {
      const start = b * spec.dataPerBlock;
      const block = dataCodewords.subarray(start, start + spec.dataPerBlock);
      dataBlocks.push(block);
      ecBlocks.push(computeReedSolomonRemainder(block, generator));
    }

    const totalCodewords =
      spec.numBlocks * (spec.dataPerBlock + spec.ecPerBlock);
    const interleaved = new Uint8Array(totalCodewords);
    let outIdx = 0;

    for (let i = 0; i < spec.dataPerBlock; i += 1) {
      for (let b = 0; b < spec.numBlocks; b += 1) {
        interleaved[outIdx] = dataBlocks[b]?.[i] ?? 0;
        outIdx += 1;
      }
    }

    for (let i = 0; i < spec.ecPerBlock; i += 1) {
      for (let b = 0; b < spec.numBlocks; b += 1) {
        interleaved[outIdx] = ecBlocks[b]?.[i] ?? 0;
        outIdx += 1;
      }
    }

    return interleaved;
  } finally {
    for (const ecBlock of ecBlocks) {
      ecBlock.fill(0);
    }
  }
}

function createEmptyGrid(size: number): boolean[][] {
  return Array.from({ length: size }, () =>
    Array.from({ length: size }, () => false),
  );
}

function cloneGrid(grid: ReadonlyArray<ReadonlyArray<boolean>>): boolean[][] {
  return grid.map((row) => row.slice());
}

function setModule(
  modules: boolean[][],
  isFunction: boolean[][],
  row: number,
  col: number,
  dark: boolean,
): void {
  const modRow = modules[row];
  const fnRow = isFunction[row];
  if (modRow !== undefined && fnRow !== undefined) {
    modRow[col] = dark;
    fnRow[col] = true;
  }
}

function drawFinderPattern(
  modules: boolean[][],
  isFunction: boolean[][],
  size: number,
  centerRow: number,
  centerCol: number,
): void {
  for (let dr = -4; dr <= 4; dr += 1) {
    for (let dc = -4; dc <= 4; dc += 1) {
      const r = centerRow + dr;
      const c = centerCol + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) {
        continue;
      }
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      const isDark = dist !== 2 && dist !== 4;
      setModule(modules, isFunction, r, c, isDark);
    }
  }
}

function drawAlignmentPattern(
  modules: boolean[][],
  isFunction: boolean[][],
  centerRow: number,
  centerCol: number,
): void {
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      const isDark = dist !== 1;
      setModule(modules, isFunction, centerRow + dr, centerCol + dc, isDark);
    }
  }
}

function drawFunctionPatterns(
  modules: boolean[][],
  isFunction: boolean[][],
  spec: QrVersionSpec,
): void {
  const { size, alignmentCoords } = spec;

  // 1. Zamanlama (timing) desenleri
  for (let i = 0; i < size; i += 1) {
    setModule(modules, isFunction, 6, i, i % 2 === 0);
    setModule(modules, isFunction, i, 6, i % 2 === 0);
  }

  // 2. 3 adet 7x7 bulucu (finder) deseni + 1-modüllük ayırıcılar
  drawFinderPattern(modules, isFunction, size, 3, 3);
  drawFinderPattern(modules, isFunction, size, 3, size - 4);
  drawFinderPattern(modules, isFunction, size, size - 4, 3);

  // 3. Hizalama (alignment) desenleri (Sürüm >= 2)
  const coordCount = alignmentCoords.length;
  for (let i = 0; i < coordCount; i += 1) {
    for (let j = 0; j < coordCount; j += 1) {
      const isTopLeft = i === 0 && j === 0;
      const isTopRight = i === 0 && j === coordCount - 1;
      const isBottomLeft = i === coordCount - 1 && j === 0;
      if (isTopLeft || isTopRight || isBottomLeft) {
        continue;
      }
      const r = alignmentCoords[i];
      const c = alignmentCoords[j];
      if (r !== undefined && c !== undefined) {
        drawAlignmentPattern(modules, isFunction, r, c);
      }
    }
  }

  // 4. Format bilgisi alanlarını rezerve et + sabit koyu modül
  drawFormatBits(modules, isFunction, size, 0);
  setModule(modules, isFunction, size - 8, 8, true);
}

function computeFormatBits(maskIndex: number): number {
  const data = (ECC_LEVEL_M_FORMAT_BITS << 3) | (maskIndex & 0x07);
  let rem = data;
  for (let i = 0; i < 10; i += 1) {
    rem = (rem << 1) ^ (((rem >>> 9) & 1) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function drawFormatBits(
  modules: boolean[][],
  isFunction: boolean[][],
  size: number,
  maskIndex: number,
): void {
  const bits = computeFormatBits(maskIndex);

  // Birinci kopya (sol üst bulucu çevresi)
  for (let i = 0; i <= 5; i += 1) {
    setModule(modules, isFunction, i, 8, ((bits >>> i) & 1) !== 0);
  }
  setModule(modules, isFunction, 7, 8, ((bits >>> 6) & 1) !== 0);
  setModule(modules, isFunction, 8, 8, ((bits >>> 7) & 1) !== 0);
  setModule(modules, isFunction, 8, 7, ((bits >>> 8) & 1) !== 0);
  for (let i = 9; i < 15; i += 1) {
    setModule(modules, isFunction, 8, 14 - i, ((bits >>> i) & 1) !== 0);
  }

  // İkinci kopya (sağ üst ve sol alt)
  for (let i = 0; i < 8; i += 1) {
    setModule(modules, isFunction, 8, size - 1 - i, ((bits >>> i) & 1) !== 0);
  }
  for (let i = 8; i < 15; i += 1) {
    setModule(
      modules,
      isFunction,
      size - 15 + i,
      8,
      ((bits >>> i) & 1) !== 0,
    );
  }
}

function placeCodewords(
  modules: boolean[][],
  isFunction: ReadonlyArray<ReadonlyArray<boolean>>,
  codewords: Uint8Array,
): void {
  const size = modules.length;
  const totalBits = codewords.length * 8;
  let bitIndex = 0;
  let goingUp = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) {
      right = 5;
    }

    for (let step = 0; step < size; step += 1) {
      const row = goingUp ? size - 1 - step : step;
      for (let colOffset = 0; colOffset < 2; colOffset += 1) {
        const col = right - colOffset;
        if (isFunction[row]?.[col] === true) {
          continue;
        }

        let dark = false;
        if (bitIndex < totalBits) {
          const byteVal = codewords[bitIndex >>> 3] ?? 0;
          dark = ((byteVal >>> (7 - (bitIndex & 7))) & 1) !== 0;
          bitIndex += 1;
        }
        const modRow = modules[row];
        if (modRow !== undefined) {
          modRow[col] = dark;
        }
      }
    }

    goingUp = !goingUp;
  }
}

function shouldInvertMask(maskIndex: number, row: number, col: number): boolean {
  switch (maskIndex) {
    case 0:
      return (row + col) % 2 === 0;
    case 1:
      return row % 2 === 0;
    case 2:
      return col % 3 === 0;
    case 3:
      return (row + col) % 3 === 0;
    case 4:
      return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5:
      return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6:
      return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    case 7:
      return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function applyMask(
  modules: boolean[][],
  isFunction: ReadonlyArray<ReadonlyArray<boolean>>,
  maskIndex: number,
): void {
  const size = modules.length;
  for (let r = 0; r < size; r += 1) {
    const modRow = modules[r];
    const fnRow = isFunction[r];
    if (modRow === undefined || fnRow === undefined) {
      continue;
    }
    for (let c = 0; c < size; c += 1) {
      if (!fnRow[c] && shouldInvertMask(maskIndex, r, c)) {
        modRow[c] = !(modRow[c] ?? false);
      }
    }
  }
}

function countFinderLikePatternsInLine(line: ReadonlyArray<boolean>): number {
  // Desenler: 10111010000 veya 00001011101 (11 modül)
  let count = 0;
  const len = line.length;
  for (let i = 0; i <= len - 11; i += 1) {
    const patternA =
      line[i] === true &&
      line[i + 1] === false &&
      line[i + 2] === true &&
      line[i + 3] === true &&
      line[i + 4] === true &&
      line[i + 5] === false &&
      line[i + 6] === true &&
      line[i + 7] === false &&
      line[i + 8] === false &&
      line[i + 9] === false &&
      line[i + 10] === false;

    const patternB =
      line[i] === false &&
      line[i + 1] === false &&
      line[i + 2] === false &&
      line[i + 3] === false &&
      line[i + 4] === true &&
      line[i + 5] === false &&
      line[i + 6] === true &&
      line[i + 7] === true &&
      line[i + 8] === true &&
      line[i + 9] === false &&
      line[i + 10] === true;

    if (patternA || patternB) {
      count += 1;
    }
  }
  return count;
}

function computePenaltyScore(
  modules: ReadonlyArray<ReadonlyArray<boolean>>,
): number {
  const size = modules.length;
  let penalty = 0;

  // Kural 1: Satır ve sütunlarda 5+ ardışık aynı renk modül
  for (let r = 0; r < size; r += 1) {
    let runColor = modules[r]?.[0] ?? false;
    let runLength = 1;
    for (let c = 1; c < size; c += 1) {
      const current = modules[r]?.[c] ?? false;
      if (current === runColor) {
        runLength += 1;
      } else {
        if (runLength >= 5) {
          penalty += 3 + (runLength - 5);
        }
        runColor = current;
        runLength = 1;
      }
    }
    if (runLength >= 5) {
      penalty += 3 + (runLength - 5);
    }
  }

  for (let c = 0; c < size; c += 1) {
    let runColor = modules[0]?.[c] ?? false;
    let runLength = 1;
    for (let r = 1; r < size; r += 1) {
      const current = modules[r]?.[c] ?? false;
      if (current === runColor) {
        runLength += 1;
      } else {
        if (runLength >= 5) {
          penalty += 3 + (runLength - 5);
        }
        runColor = current;
        runLength = 1;
      }
    }
    if (runLength >= 5) {
      penalty += 3 + (runLength - 5);
    }
  }

  // Kural 2: 2x2 aynı renk bloklar
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const color = modules[r]?.[c] ?? false;
      if (
        (modules[r]?.[c + 1] ?? false) === color &&
        (modules[r + 1]?.[c] ?? false) === color &&
        (modules[r + 1]?.[c + 1] ?? false) === color
      ) {
        penalty += 3;
      }
    }
  }

  // Kural 3: Bulucu benzeri 1:1:3:1:1 desenleri
  for (let r = 0; r < size; r += 1) {
    const row = modules[r];
    if (row !== undefined) {
      penalty += countFinderLikePatternsInLine(row) * 40;
    }
  }

  const colBuffer = new Array<boolean>(size);
  for (let c = 0; c < size; c += 1) {
    for (let r = 0; r < size; r += 1) {
      colBuffer[r] = modules[r]?.[c] ?? false;
    }
    penalty += countFinderLikePatternsInLine(colBuffer) * 40;
  }

  // Kural 4: Koyu modül oranının %50'den sapması
  let darkCount = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r]?.[c] === true) {
        darkCount += 1;
      }
    }
  }
  const totalModules = size * size;
  const k = Math.floor(
    Math.abs(darkCount * 20 - totalModules * 10) / totalModules,
  );
  penalty += k * 10;

  return penalty;
}

/**
 * Verilen 1..84 baytlık UTF-8/ASCII metin için ISO/IEC 18004 (ECC Seviye M)
 * uyumlu kare QR kod matrisi üretir.
 */
export function generateQrMatrix(text: string): QrMatrixResult {
  if (typeof text !== 'string' || text.length === 0) {
    throw new RangeError('QR kod üretimi için boş olmayan metin gereklidir.');
  }

  const payload = new TextEncoder().encode(text);
  let dataCodewords: Uint8Array | null = null;
  let interleaved: Uint8Array | null = null;

  try {
    const spec = QR_VERSION_SPECS.find((item) => payload.length <= item.maxBytes);
    if (spec === undefined) {
      throw new RangeError(
        `QR kod verisi desteklenen azami 84 bayt sınırını aşıyor (alınan: ${payload.length} bayt).`,
      );
    }

    dataCodewords = encodeByteModeDataCodewords(payload, spec);
    interleaved = buildInterleavedCodewords(dataCodewords, spec);

    const baseModules = createEmptyGrid(spec.size);
    const isFunction = createEmptyGrid(spec.size);
    drawFunctionPatterns(baseModules, isFunction, spec);
    placeCodewords(baseModules, isFunction, interleaved);

    let bestPenalty = Number.POSITIVE_INFINITY;
    let bestModules = baseModules;

    for (let maskIndex = 0; maskIndex < 8; maskIndex += 1) {
      const candidate = cloneGrid(baseModules);
      applyMask(candidate, isFunction, maskIndex);
      drawFormatBits(candidate, isFunction, spec.size, maskIndex);

      const penalty = computePenaltyScore(candidate);
      if (penalty < bestPenalty) {
        bestPenalty = penalty;
        bestModules = candidate;
      }
    }

    return {
      version: spec.version,
      size: spec.size,
      modules: bestModules,
    };
  } finally {
    payload.fill(0);
    dataCodewords?.fill(0);
    interleaved?.fill(0);
  }
}
