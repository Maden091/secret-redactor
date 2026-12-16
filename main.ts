const fs = process.getBuiltinModule("node:fs");
const path = process.getBuiltinModule("node:path");

// Character class bitflags for ASCII bytes (0x80..0xFF stay 0, matching non-Unicode JS regex).
const F_DIGIT = 1;      // 0-9
const F_ALPHA = 2;      // A-Za-z
const F_WORD = 4;       // A-Za-z0-9_  (\w)
const F_KEY = 8;        // A-Za-z0-9_-
const F_LOCAL = 16;     // A-Za-z0-9._%+-
const F_DOMAIN = 32;    // A-Za-z0-9.-
const F_CARD_SEP = 64;  // '-' or ' '
const F_CARD_ANY = 128; // 0-9, '-', ' '

const CHAR_FLAGS = new Uint8Array(256);
for (let c = 48; c <= 57; c++) {
  CHAR_FLAGS[c] = F_DIGIT | F_WORD | F_KEY | F_LOCAL | F_DOMAIN | F_CARD_ANY;
}
for (let c = 65; c <= 90; c++) {
  CHAR_FLAGS[c] = F_ALPHA | F_WORD | F_KEY | F_LOCAL | F_DOMAIN;
}
for (let c = 97; c <= 122; c++) {
  CHAR_FLAGS[c] = F_ALPHA | F_WORD | F_KEY | F_LOCAL | F_DOMAIN;
}
CHAR_FLAGS[95] = F_WORD | F_KEY | F_LOCAL;             // '_'
CHAR_FLAGS[45] = F_KEY | F_LOCAL | F_DOMAIN | F_CARD_SEP | F_CARD_ANY; // '-'
CHAR_FLAGS[46] = F_LOCAL | F_DOMAIN;                   // '.'
CHAR_FLAGS[37] = F_LOCAL;                              // '%'
CHAR_FLAGS[43] = F_LOCAL;                              // '+'
CHAR_FLAGS[32] = F_CARD_SEP | F_CARD_ANY;              // ' '

const K_UNDER = Buffer.from("k_");

function copySmallOrMove(buf, dst, src, len) {
  if (len <= 64) {
    for (let k = 0; k < len; k++) buf[dst + k] = buf[src + k];
  } else {
    buf.copyWithin(dst, src, src + len);
  }
}

// Pass 1: /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> '[KEY]' (in-place: 5 < 15)
function redactKeys(buf) {
  const len = buf.length;
  if (len < 15) return buf;

  let searchPos = 1;
  let lastEnd = 0;
  let outPos = 0;
  let matched = false;
  const maxIdx = len - 14; // idx + 2 + 12 <= len

  while (searchPos <= maxIdx) {
    const idx = buf.indexOf(K_UNDER, searchPos);
    if (idx === -1 || idx > maxIdx) break;

    const prev = buf[idx - 1];
    let start;
    if (prev === 115 || prev === 112) {
      // 's' or 'p'
      start = idx - 1;
    } else if (prev === 102 && idx >= 2 && buf[idx - 2] === 109) {
      // 'mf'
      start = idx - 2;
    } else {
      searchPos = idx + 2;
      continue;
    }

    const bodyStart = idx + 2;
    let end = bodyStart;
    while (end < len && (CHAR_FLAGS[buf[end]] & F_KEY)) end++;

    if (end - bodyStart < 12) {
      searchPos = end + 2;
      continue;
    }

    if (!matched) {
      matched = true;
      outPos = start;
    } else {
      const copyLen = start - lastEnd;
      if (copyLen > 0) {
        copySmallOrMove(buf, outPos, lastEnd, copyLen);
        outPos += copyLen;
      }
    }
    // Write "[KEY]"
    buf[outPos] = 91;
    buf[outPos + 1] = 75;
    buf[outPos + 2] = 69;
    buf[outPos + 3] = 89;
    buf[outPos + 4] = 93;
    outPos += 5;

    lastEnd = end;
    searchPos = end + 2;
  }

  if (!matched) return buf;
  const tailLen = len - lastEnd;
  if (tailLen > 0) {
    copySmallOrMove(buf, outPos, lastEnd, tailLen);
    outPos += tailLen;
  }
  return buf.subarray(0, outPos);
}

// Pass 2: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> '[EMAIL]'
// In-place while outPos + copyLen + 7 <= matchEnd; lazily spills to a fresh buffer
// only if 6-byte emails (e.g. a@b.cd -> [EMAIL]) cause net growth.
function redactEmails(buf) {
  const len = buf.length;
  if (len < 6) return buf;

  const atLimit = len - 4; // need at least 4 bytes after '@' (x.yy)
  let searchPos = 1;
  let lastEnd = 0;
  let out = buf;
  let outPos = 0;
  let matched = false;

  while (searchPos < atLimit) {
    const at = buf.indexOf(64, searchPos); // '@'
    if (at === -1 || at >= atLimit) break;

    if (at <= lastEnd || !(CHAR_FLAGS[buf[at - 1]] & F_LOCAL)) {
      searchPos = at + 1;
      continue;
    }

    let p = at + 1;
    let bestDot = -1;
    while (p < len && (CHAR_FLAGS[buf[p]] & F_DOMAIN)) {
      if (
        buf[p] === 46 &&
        p >= at + 2 &&
        p + 2 < len &&
        (CHAR_FLAGS[buf[p + 1]] & F_ALPHA) &&
        (CHAR_FLAGS[buf[p + 2]] & F_ALPHA)
      ) {
        bestDot = p;
      }
      p++;
    }

    if (bestDot === -1) {
      searchPos = at + 1;
      continue;
    }

    let matchEnd = bestDot + 3;
    while (matchEnd < p && (CHAR_FLAGS[buf[matchEnd]] & F_ALPHA)) matchEnd++;

    let matchStart = at - 1;
    while (matchStart > lastEnd && (CHAR_FLAGS[buf[matchStart - 1]] & F_LOCAL)) {
      matchStart--;
    }

    if (!matched) {
      matched = true;
      if (matchStart + 7 <= matchEnd) {
        // Stay in-place; [0..matchStart) is already in buf.
        outPos = matchStart;
      } else {
        // First match is 6 bytes -> spill to new buffer.
        out = Buffer.allocUnsafe(len + 64);
        if (matchStart > 0) buf.copy(out, 0, 0, matchStart);
        outPos = matchStart;
      }
    } else {
      const copyLen = matchStart - lastEnd;
      if (out === buf) {
        if (outPos + copyLen + 7 <= matchEnd) {
          if (copyLen > 0) {
            copySmallOrMove(buf, outPos, lastEnd, copyLen);
            outPos += copyLen;
          }
        } else {
          // Spill from in-place to a new buffer before overwriting matchEnd.
          const nextLen = Math.max(len + 64, outPos + copyLen + 7);
          const grown = Buffer.allocUnsafe(nextLen);
          if (outPos > 0) buf.copy(grown, 0, 0, outPos);
          if (copyLen > 0) {
            buf.copy(grown, outPos, lastEnd, matchStart);
            outPos += copyLen;
          }
          out = grown;
        }
      } else {
        if (outPos + copyLen + 7 > out.length) {
          const nextLen = Math.max(out.length + (out.length >> 1), outPos + copyLen + 7);
          const grown = Buffer.allocUnsafe(nextLen);
          out.copy(grown, 0, 0, outPos);
          out = grown;
        }
        if (copyLen > 0) {
          buf.copy(out, outPos, lastEnd, matchStart);
          outPos += copyLen;
        }
      }
    }

    // Write "[EMAIL]"
    out[outPos] = 91;
    out[outPos + 1] = 69;
    out[outPos + 2] = 77;
    out[outPos + 3] = 65;
    out[outPos + 4] = 73;
    out[outPos + 5] = 76;
    out[outPos + 6] = 93;
    outPos += 7;

    lastEnd = matchEnd;
    searchPos = matchEnd + 1;
  }

  if (!matched) return buf;
  const tailLen = len - lastEnd;
  if (tailLen > 0) {
    if (out === buf) {
      copySmallOrMove(buf, outPos, lastEnd, tailLen);
    } else {
      if (outPos + tailLen > out.length) {
        const grown = Buffer.allocUnsafe(outPos + tailLen);
        out.copy(grown, 0, 0, outPos);
        out = grown;
      }
      buf.copy(out, outPos, lastEnd, len);
    }
    outPos += tailLen;
  }
  return out.subarray(0, outPos);
}

// Pass 3: /\b(?:\d{4}[- ]?){3}\d{4}\b/g -> '[CARD]' (in-place: 6 < 16)
function redactCards(buf) {
  const len = buf.length;
  if (len < 16) return buf;

  const flags = CHAR_FLAGS;
  const limit = len - 16;
  let i = 0;
  let lastEnd = 0;
  let outPos = 0;
  let matched = false;

  while (i <= limit) {
    // 16-byte stride check: any match starting in [i..i+15] must cover i+15
    // using only digits, '-', or ' '.
    const f15 = flags[buf[i + 15]];
    if (!(f15 & F_CARD_ANY)) {
      i += 16;
      continue;
    }
    // At exact start i, offset i+15 is always inside group 4 (must be a digit).
    // If buf[i+15] is '-' or ' ', it can only be inside a card if both neighbors are digits.
    if (!(f15 & F_DIGIT)) {
      if (
        !(flags[buf[i + 14]] & F_DIGIT) ||
        i + 16 >= len ||
        !(flags[buf[i + 16]] & F_DIGIT)
      ) {
        i += 16;
      } else if (!(flags[buf[i + 3]] & F_DIGIT)) {
        i += 4;
      } else {
        i += 1;
      }
      continue;
    }

    // Check 4-digit group 1 backwards for skip-4 stride on non-digits.
    if (!(flags[buf[i + 3]] & F_DIGIT)) {
      i += 4;
      continue;
    }
    if (!(flags[buf[i + 2]] & F_DIGIT)) {
      i += 3;
      continue;
    }
    if (!(flags[buf[i + 1]] & F_DIGIT)) {
      i += 2;
      continue;
    }
    if (!(flags[buf[i]] & F_DIGIT)) {
      i += 1;
      continue;
    }

    // Leading \b check
    if (i > 0 && (flags[buf[i - 1]] & F_WORD)) {
      i += 4;
      while (i <= limit && (flags[buf[i]] & F_WORD)) i++;
      i++;
      continue;
    }

    // Unrolled match of groups 2, 3, 4 (optional '-'/' ' + 4 digits each)
    let p = i + 4;
    if (p < len && (flags[buf[p]] & F_CARD_SEP)) p++;
    if (
      p + 12 <= len &&
      (flags[buf[p]] & F_DIGIT) &&
      (flags[buf[p + 1]] & F_DIGIT) &&
      (flags[buf[p + 2]] & F_DIGIT) &&
      (flags[buf[p + 3]] & F_DIGIT)
    ) {
      p += 4;
      if (p < len && (flags[buf[p]] & F_CARD_SEP)) p++;
      if (
        p + 8 <= len &&
        (flags[buf[p]] & F_DIGIT) &&
        (flags[buf[p + 1]] & F_DIGIT) &&
        (flags[buf[p + 2]] & F_DIGIT) &&
        (flags[buf[p + 3]] & F_DIGIT)
      ) {
        p += 4;
        if (p < len && (flags[buf[p]] & F_CARD_SEP)) p++;
        if (
          p + 4 <= len &&
          (flags[buf[p]] & F_DIGIT) &&
          (flags[buf[p + 1]] & F_DIGIT) &&
          (flags[buf[p + 2]] & F_DIGIT) &&
          (flags[buf[p + 3]] & F_DIGIT)
        ) {
          p += 4;
          // Trailing \b check
          if (p === len || !(flags[buf[p]] & F_WORD)) {
            if (!matched) {
              matched = true;
              outPos = i;
            } else {
              const copyLen = i - lastEnd;
              if (copyLen > 0) {
                copySmallOrMove(buf, outPos, lastEnd, copyLen);
                outPos += copyLen;
              }
            }
            // Write "[CARD]"
            buf[outPos] = 91;
            buf[outPos + 1] = 67;
            buf[outPos + 2] = 65;
            buf[outPos + 3] = 82;
            buf[outPos + 4] = 68;
            buf[outPos + 5] = 93;
            outPos += 6;

            lastEnd = p;
            i = p + 1;
            continue;
          }
        }
      }
    }

    // buf[i..i+3] are all word chars, so no leading \b can exist until after the word run.
    i += 4;
    while (i <= limit && (flags[buf[i]] & F_WORD)) i++;
    i++;
  }

  if (!matched) return buf;
  const tailLen = len - lastEnd;
  if (tailLen > 0) {
    copySmallOrMove(buf, outPos, lastEnd, tailLen);
    outPos += tailLen;
  }
  return buf.subarray(0, outPos);
}

function redactBuffer(buf) {
  return redactCards(redactEmails(redactKeys(buf)));
}

function listInputFiles(inputDir) {
  let entries;
  try {
    entries = fs.readdirSync(inputDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const files = [];
  for (let i = 0; i < entries.length; i++) {
    const ent = entries[i];
    if (ent.name.endsWith(".in") && (ent.isFile() || ent.isSymbolicLink())) {
      files.push(ent.name);
    }
  }
  files.sort();
  return files;
}

function runBatch(inputDir, outputDir, files) {
  if (!fs.existsSync(outputDir)) {
    fs.mkdirSync(outputDir, { recursive: true });
  }
  for (let i = 0; i < files.length; i++) {
    const name = files[i];
    const inPath = path.join(inputDir, name);
    const outPath = path.join(outputDir, name.slice(0, -3) + ".out");
    const raw = fs.readFileSync(inPath);
    const sanitized = redactBuffer(raw);
    fs.writeFileSync(outPath, sanitized);
  }
}

function runStdin() {
  if (process.stdin.isTTY) return;
  const chunks = [];
  process.stdin.on("data", (chunk) => chunks.push(chunk));
  process.stdin.on("end", () => {
    const raw = Buffer.concat(chunks);
    const sanitized = redactBuffer(raw);
    process.stdout.write(sanitized);
  });
}

function main() {
  const inputDir = process.env.MAKEFUN_INPUT_DIR || "/input";
  const outputDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";
  const files = listInputFiles(inputDir);
  if (files.length > 0) {
    runBatch(inputDir, outputDir, files);
  } else {
    runStdin();
  }
}

main();
