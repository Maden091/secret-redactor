[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Maden091/secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Maden091/secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

# Fastest Log Secret Redactor

High-throughput, byte-preserving log sanitizer in zero-dependency Node.js (`main.ts`, compatible with Node 22+ and plain `.mjs` execution).

## How It Works

Each input file is read once directly into a raw `Buffer` (no UTF-8 decoding, no string re-encoding) and written once to disk. Because all scanning operates on raw octets (`0x00`–`0xFF`) with ASCII-only character classes (`0x80`–`0xFF` treated identically to non-Unicode JS regex `latin1` mode), every non-sensitive byte—including invalid UTF-8 sequences, `NUL` bytes, CRLF endings, and trailing newlines—is preserved byte-for-byte.

Sanitization runs in three strict passes in exact order:

1. **API Keys (`[KEY]`)**  
   Matches `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` and replaces with `[KEY]`.  
   Anchored with SIMD `Buffer.prototype.indexOf("k_")` (shared by all three prefixes `sk_`, `pk_`, `mfk_`) and compacted **in-place** (`5 < 15` bytes).
2. **Email Addresses (`[EMAIL]`)**  
   Matches `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` and replaces with `[EMAIL]`.  
   Anchored with single-byte SIMD `Buffer.prototype.indexOf(0x40)` (`@`), avoiding regex backtracking across non-email tokens. Compacts **in-place** while net length shrinks or stays equal, and lazily spills to an output buffer only if 6-byte emails (such as `a@b.cd` -> `[EMAIL]`) cause net growth.
3. **Payment Card Numbers (`[CARD]`)**  
   Matches `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` and replaces with `[CARD]`.  
   Uses a 256-byte character-class bitmask table and a **16-byte stride** probe on `buf[i + 15]` (skipping 16 bytes whenever `i + 15` cannot belong to any valid card, including spaces/hyphens not flanked by digits), verifying exact ASCII `\b` boundaries and compacting **in-place** (`6 < 16` bytes).

If a pass finds no matches, it returns the input `Buffer` untouched with zero copies and zero allocations. Running the passes in this exact order preserves cross-pattern interactions—for example, API keys containing email-like segments are masked as `[KEY]` first, and word boundaries introduced by `[KEY]` or `[EMAIL]` brackets are honored by the subsequent `[CARD]` pass.

Built-in modules are loaded via `process.getBuiltinModule` with plain JavaScript syntax (no TypeScript-only annotations or ESM/CJS ambiguity), so `main.ts` executes cleanly with zero warnings on Node 22+ both as `main.ts` and if copied to `main.mjs`.

## Usage

### Batch Mode (Grader / Directory)

By default, the script scans `MAKEFUN_INPUT_DIR` (default `/input`) for all `*.in` files and writes each sanitized result to `MAKEFUN_OUTPUT_DIR/<id>.out` (default `/output`):

```bash
MAKEFUN_INPUT_DIR=/input MAKEFUN_OUTPUT_DIR=/output node main.ts
```

It works regardless of the current working directory (for example, `cwd = /`) and only writes inside `MAKEFUN_OUTPUT_DIR`.

### Standard Input Fallback (Local Testing)

When no `*.in` files are present in the input directory, `main.ts` reads from `stdin` and writes to `stdout`:

```bash
printf 'user=alice@example.com token=sk_1234567890abcdef card=4532-1111-2222-3333 ok=200\n' | node main.ts
```

Expected output:

```text
user=[EMAIL] token=[KEY] card=[CARD] ok=200
```

## License

MIT — see [LICENSE](./LICENSE).
