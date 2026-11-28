<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Decoder for .xz files, pure PHP.
 *
 * Debian publishes some package lists only as "Packages.xz" (bookworm-updates,
 * bookworm-security) and PHP has no xz support of its own. This class reads
 * the xz container (one or more streams, blocks with the LZMA2 filter only)
 * and decodes LZMA2, following the format specifications of xz / LZMA2 and
 * the structure of xz-embedded (public domain).
 *
 * Input is never trusted: every size and distance is checked, the output is
 * limited ($maxOut), any unknown flag, filter or broken checksum ends the
 * decoding with null. The integrity of a list is additionally ensured by its
 * SHA-256 from the repository's InRelease file before it is decoded.
 */
final class XzDecoder
{
    private const MAGIC  = "\xFD7zXZ\x00";
    private const FOOTER = 'YZ';
    private const CHECK_SIZES = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64];

    private string $in = '';
    private int $inPos = 0;
    private int $inEnd = 0;

    // range decoder
    private int $range = 0;
    private int $code = 0;

    // output = dictionary
    private string $out = '';
    private int $dictStart = 0;   // position of the last dictionary reset
    private int $maxOut = 0;

    // LZMA state
    private int $lc = 0;
    private int $lp = 0;
    private int $pb = 0;
    private int $state = 0;
    private int $rep0 = 0;
    private int $rep1 = 0;
    private int $rep2 = 0;
    private int $rep3 = 0;
    private int $pending = 0;     // rest of a match that did not fit into the last chunk
    /** @var array<int, int> */
    private array $p = [];
    private bool $propsKnown = false;

    // offsets into $p
    private const IS_MATCH = 0;        // 12 * 16
    private const IS_REP = 192;        // 12
    private const IS_REP0 = 204;
    private const IS_REP1 = 216;
    private const IS_REP2 = 228;
    private const IS_REP0_LONG = 240;  // 12 * 16
    private const DIST_SLOT = 432;     // 4 * 64
    private const DIST_SPECIAL = 688;  // 114
    private const DIST_ALIGN = 802;    // 16
    private const LEN_MATCH = 818;     // 514
    private const LEN_REP = 1332;      // 514
    private const LITERAL = 1846;      // 0x300 << (lc + lp)

    /**
     * @return string|null the decoded data, null on any error or when the output would exceed $maxOut
     */
    public static function decode(string $data, int $maxOut): ?string
    {
        $d = new self();
        try {
            return $d->run($data, $maxOut);
        } catch (\RuntimeException) {
            return null;
        }
    }

    private function run(string $data, int $maxOut): string
    {
        $this->in     = $data;
        $this->inPos  = 0;
        $this->inEnd  = strlen($data);
        $this->maxOut = $maxOut;
        $result  = '';
        $streams = 0;
        while ($this->inPos < $this->inEnd) {
            if ($streams > 0) {
                // stream padding: null bytes in groups of four, then maybe another stream
                $pad = 0;
                while ($this->inPos < $this->inEnd && $this->in[$this->inPos] === "\x00") {
                    $this->inPos++;
                    $pad++;
                }
                if ($pad % 4 !== 0) {
                    $this->fail();
                }
                if ($this->inPos >= $this->inEnd) {
                    break;
                }
            }
            $result .= $this->stream(strlen($result));
            if (++$streams > 64) {
                $this->fail();
            }
        }
        if ($streams === 0) {
            $this->fail();
        }
        return $result;
    }

    private function fail(): never
    {
        throw new \RuntimeException('xz');
    }

    private function take(int $n): string
    {
        if ($n < 0 || $this->inPos + $n > $this->inEnd) {
            $this->fail();
        }
        $s = substr($this->in, $this->inPos, $n);
        $this->inPos += $n;
        return $s;
    }

    private function byte(): int
    {
        if ($this->inPos >= $this->inEnd) {
            $this->fail();
        }
        return ord($this->in[$this->inPos++]);
    }

    /** xz variable-length integer (max 9 bytes, 63 bits) */
    private function varint(): int
    {
        $v = 0;
        for ($i = 0; $i < 9; $i++) {
            $b = $this->byte();
            $v |= ($b & 0x7F) << (7 * $i);
            if (($b & 0x80) === 0) {
                if ($b === 0 && $i > 0) {
                    $this->fail(); // not the shortest form
                }
                return $v;
            }
        }
        $this->fail();
    }

    private static function le32(string $s): int
    {
        $u = unpack('V', $s);
        return $u === false ? -1 : (int) $u[1];
    }

    private function stream(int $outSoFar): string
    {
        $header = $this->take(12);
        if (substr($header, 0, 6) !== self::MAGIC || $header[6] !== "\x00"
            || crc32(substr($header, 6, 2)) !== self::le32(substr($header, 8, 4))) {
            $this->fail();
        }
        $check = ord($header[7]);
        if ($check > 0x0F) {
            $this->fail();
        }
        $checkSize = self::CHECK_SIZES[$check];
        $streamOut = '';
        $records   = [];
        while (true) {
            $first = $this->byte();
            if ($first === 0) {
                break; // index indicator
            }
            $blockStart = $this->inPos - 1;
            $hdrSize    = ($first + 1) * 4;
            $hdr        = chr($first) . $this->take($hdrSize - 1);
            if (crc32(substr($hdr, 0, $hdrSize - 4)) !== self::le32(substr($hdr, $hdrSize - 4))) {
                $this->fail();
            }
            [$compressedSize, $uncompressedSize, $dictSize] = self::blockHeader(substr($hdr, 0, $hdrSize - 4));
            $dataStart  = $this->inPos;
            $block      = $this->lzma2($outSoFar + strlen($streamOut), $dictSize);
            $compressed = $this->inPos - $dataStart;
            if (($compressedSize !== null && $compressed !== $compressedSize)
                || ($uncompressedSize !== null && strlen($block) !== $uncompressedSize)) {
                $this->fail();
            }
            while (($this->inPos - $blockStart) % 4 !== 0) {
                if ($this->byte() !== 0) {
                    $this->fail();
                }
            }
            $sum = $this->take($checkSize);
            if ($check === 1 && crc32($block) !== self::le32($sum)) {
                $this->fail();
            }
            if ($check === 10 && hash('sha256', $block, true) !== $sum) {
                $this->fail();
            }
            // CRC64 (4) is not verified here: the whole file was checked with SHA-256 before
            $records[]  = strlen($block);
            $streamOut .= $block;
            if (count($records) > 100000) {
                $this->fail();
            }
        }
        // index: number of records, (unpadded size, uncompressed size) per record, padding, CRC32
        $indexStart = $this->inPos - 1;
        $n = $this->varint();
        if ($n !== count($records)) {
            $this->fail();
        }
        for ($i = 0; $i < $n; $i++) {
            $this->varint();
            if ($this->varint() !== $records[$i]) {
                $this->fail();
            }
        }
        while (($this->inPos - $indexStart) % 4 !== 0) {
            if ($this->byte() !== 0) {
                $this->fail();
            }
        }
        $indexCrc = self::le32($this->take(4));
        if (crc32(substr($this->in, $indexStart, $this->inPos - 4 - $indexStart)) !== $indexCrc) {
            $this->fail();
        }
        $footer = $this->take(12);
        if (substr($footer, 10, 2) !== self::FOOTER || substr($footer, 8, 2) !== substr($header, 6, 2)
            || crc32(substr($footer, 4, 6)) !== self::le32(substr($footer, 0, 4))) {
            $this->fail();
        }
        return $streamOut;
    }

    /**
     * @return array{0:int|null, 1:int|null, 2:int} compressed size, uncompressed size, dictionary size
     */
    private static function blockHeader(string $h): array
    {
        $flags = ord($h[1]);
        if (($flags & 0x3C) !== 0 || ($flags & 0x03) !== 0) {
            throw new \RuntimeException('xz'); // reserved bits, or more than one filter
        }
        $pos  = 2;
        $read = static function () use ($h, &$pos): int {
            $v = 0;
            for ($i = 0; $i < 9; $i++) {
                if ($pos >= strlen($h)) {
                    throw new \RuntimeException('xz');
                }
                $b = ord($h[$pos++]);
                $v |= ($b & 0x7F) << (7 * $i);
                if (($b & 0x80) === 0) {
                    return $v;
                }
            }
            throw new \RuntimeException('xz');
        };
        $compressed   = ($flags & 0x40) !== 0 ? $read() : null;
        $uncompressed = ($flags & 0x80) !== 0 ? $read() : null;
        if ($read() !== 0x21 || $read() !== 1 || $pos >= strlen($h)) {
            throw new \RuntimeException('xz'); // only LZMA2 with one property byte
        }
        $prop = ord($h[$pos++]);
        if ($prop > 40) {
            throw new \RuntimeException('xz');
        }
        $dict = $prop === 40 ? 0xFFFFFFFF : (2 | ($prop & 1)) << (($prop >> 1) + 11);
        for (; $pos < strlen($h); $pos++) {
            if ($h[$pos] !== "\x00") {
                throw new \RuntimeException('xz'); // header padding must be null
            }
        }
        return [$compressed, $uncompressed, $dict];
    }

    // ------------------------------------------------------------------ LZMA2

    private function lzma2(int $outBefore, int $dictSize): string
    {
        $this->out        = '';
        $this->dictStart  = 0;
        $this->propsKnown = false;
        $this->pending    = 0;
        $needDictReset    = true;
        while (true) {
            $ctrl = $this->byte();
            if ($ctrl === 0x00) {
                return $this->out;
            }
            if ($ctrl === 0x01 || $ctrl === 0x02) {
                if ($ctrl === 0x01) {
                    $this->dictStart = strlen($this->out);
                    $needDictReset   = false;
                } elseif ($needDictReset) {
                    $this->fail();
                }
                $size = ($this->byte() << 8 | $this->byte()) + 1;
                $this->grow($outBefore, $size);
                $this->out .= $this->take($size);
                $this->pending = 0;
                continue;
            }
            if ($ctrl < 0x80) {
                $this->fail();
            }
            $unpacked = (($ctrl & 0x1F) << 16) + ($this->byte() << 8 | $this->byte()) + 1;
            $packed   = ($this->byte() << 8 | $this->byte()) + 1;
            $reset    = ($ctrl >> 5) & 0x03;
            if ($reset === 3) {
                $this->dictStart = strlen($this->out);
                $needDictReset   = false;
                $this->pending   = 0;
            } elseif ($needDictReset) {
                $this->fail();
            }
            if ($reset >= 2) {
                $props = $this->byte();
                if ($props > 224) {
                    $this->fail();
                }
                $this->lc = $props % 9;
                $props    = intdiv($props, 9);
                $this->lp = $props % 5;
                $this->pb = intdiv($props, 5);
                if ($this->lc + $this->lp > 4 || $this->pb > 4) {
                    $this->fail();
                }
                $this->propsKnown = true;
            } elseif (!$this->propsKnown) {
                $this->fail();
            }
            if ($reset >= 1) {
                $this->resetState();
            }
            $this->grow($outBefore, $unpacked);
            $chunkEnd = $this->inPos + $packed;
            if ($chunkEnd > $this->inEnd || $packed < 5) {
                $this->fail();
            }
            $this->lzmaChunk(strlen($this->out) + $unpacked, $chunkEnd);
            if ($this->inPos !== $chunkEnd) {
                $this->fail();
            }
        }
    }

    private function grow(int $outBefore, int $n): void
    {
        if ($outBefore + strlen($this->out) + $n > $this->maxOut) {
            $this->fail();
        }
    }

    private function resetState(): void
    {
        $size     = self::LITERAL + (0x300 << ($this->lc + $this->lp));
        $this->p  = array_fill(0, $size, 1024);
        $this->state = 0;
        $this->rep0  = $this->rep1 = $this->rep2 = $this->rep3 = 0;
        $this->pending = 0;
    }

    private function lzmaChunk(int $outEnd, int $chunkEnd): void
    {
        // range decoder start: 5 bytes, the first is always 0
        if ($this->byte() !== 0) {
            $this->fail();
        }
        $code = 0;
        for ($i = 0; $i < 4; $i++) {
            $code = ($code << 8) | $this->byte();
        }
        $this->code  = $code;
        $this->range = 0xFFFFFFFF;
        if ($this->code === $this->range) {
            $this->fail();
        }

        $pbMask = (1 << $this->pb) - 1;
        $lpMask = (1 << $this->lp) - 1;
        $lc     = $this->lc;
        $out    = &$this->out;
        $pos    = strlen($out);

        if ($this->pending > 0) {
            $pos = $this->copyMatch($this->pending, $outEnd);
        }
        while ($pos < $outEnd) {
            $posState = $pos & $pbMask;
            $state    = $this->state;
            if ($this->bit(self::IS_MATCH + ($state << 4) + $posState) === 0) {
                // literal
                $prev = $pos > $this->dictStart ? ord($out[$pos - 1]) : 0;
                $base = self::LITERAL + 0x300 * ((($pos & $lpMask) << $lc) + ($prev >> (8 - $lc)));
                $symbol = 1;
                if ($state < 7) {
                    do {
                        $symbol = ($symbol << 1) | $this->bit($base + $symbol);
                    } while ($symbol < 0x100);
                } else {
                    $back = $pos - $this->rep0 - 1;
                    if ($back < $this->dictStart) {
                        $this->fail();
                    }
                    $matchByte = ord($out[$back]) << 1;
                    $offset    = 0x100;
                    do {
                        $matchBit   = $matchByte & $offset;
                        $matchByte <<= 1;
                        if ($this->bit($base + $offset + $matchBit + $symbol) === 1) {
                            $symbol = ($symbol << 1) | 1;
                            $offset = $matchBit;
                        } else {
                            $symbol <<= 1;
                            $offset &= ~$matchBit;
                        }
                    } while ($symbol < 0x100);
                }
                $out .= chr($symbol & 0xFF);
                $pos++;
                $this->state = $state <= 3 ? 0 : ($state <= 9 ? $state - 3 : $state - 6);
                continue;
            }
            if ($this->bit(self::IS_REP + $state) === 1) {
                if ($pos <= $this->dictStart) {
                    $this->fail();
                }
                if ($this->bit(self::IS_REP0 + $state) === 0) {
                    if ($this->bit(self::IS_REP0_LONG + ($state << 4) + $posState) === 0) {
                        // short rep: one byte at distance rep0
                        $this->state = $state < 7 ? 9 : 11;
                        $back = $pos - $this->rep0 - 1;
                        if ($back < $this->dictStart) {
                            $this->fail();
                        }
                        $out .= $out[$back];
                        $pos++;
                        continue;
                    }
                } else {
                    if ($this->bit(self::IS_REP1 + $state) === 0) {
                        $dist = $this->rep1;
                    } else {
                        if ($this->bit(self::IS_REP2 + $state) === 0) {
                            $dist = $this->rep2;
                        } else {
                            $dist       = $this->rep3;
                            $this->rep3 = $this->rep2;
                        }
                        $this->rep2 = $this->rep1;
                    }
                    $this->rep1 = $this->rep0;
                    $this->rep0 = $dist;
                }
                $this->state = $state < 7 ? 8 : 11;
                $len = $this->length(self::LEN_REP, $posState);
            } else {
                $this->rep3 = $this->rep2;
                $this->rep2 = $this->rep1;
                $this->rep1 = $this->rep0;
                $len = $this->length(self::LEN_MATCH, $posState);
                $this->state = $state < 7 ? 7 : 10;
                $this->rep0  = $this->distance($len);
                if ($this->rep0 === 0xFFFFFFFF) {
                    $this->fail(); // end marker is not allowed in LZMA2
                }
            }
            $pos = $this->copyMatch($len, $outEnd);
        }
        // the range decoder must end exactly at the chunk end with code 0
        $this->normalize();
        if ($this->code !== 0) {
            $this->fail();
        }
    }

    private function copyMatch(int $len, int $outEnd): int
    {
        $out  = &$this->out;
        $pos  = strlen($out);
        $dist = $this->rep0 + 1;
        if ($pos - $dist < $this->dictStart) {
            $this->fail();
        }
        $n = min($len, $outEnd - $pos);
        $this->pending = $len - $n;
        $from = $pos - $dist;
        if ($dist >= $n) {
            $out .= substr($out, $from, $n);
        } else {
            // overlapping copy: repeat the last $dist bytes
            $chunk = substr($out, $from, $dist);
            $out  .= substr(str_repeat($chunk, intdiv($n, $dist) + 1), 0, $n);
        }
        return $pos + $n;
    }

    private function length(int $base, int $posState): int
    {
        if ($this->bit($base) === 0) {
            return $this->tree($base + 2 + ($posState << 3), 8) + 2;
        }
        if ($this->bit($base + 1) === 0) {
            return $this->tree($base + 2 + 128 + ($posState << 3), 8) + 10;
        }
        return $this->tree($base + 2 + 256, 256) + 18;
    }

    private function distance(int $len): int
    {
        $lenState = min($len - 2, 3);
        $slot = $this->tree(self::DIST_SLOT + ($lenState << 6), 64);
        if ($slot < 4) {
            return $slot;
        }
        $limit = ($slot >> 1) - 1;
        $dist  = (2 | ($slot & 1)) << $limit;
        if ($slot < 14) {
            $base = self::DIST_SPECIAL + $dist - $slot - 1;
            $symbol = 1;
            for ($i = 0; $i < $limit; $i++) {
                if ($this->bit($base + $symbol) === 1) {
                    $symbol = ($symbol << 1) | 1;
                    $dist  += 1 << $i;
                } else {
                    $symbol <<= 1;
                }
            }
            return $dist;
        }
        $direct = 0;
        for ($i = $limit - 4; $i > 0; $i--) {
            $this->normalize();
            $this->range >>= 1;
            $bit = 0;
            if ($this->code >= $this->range) {
                $this->code -= $this->range;
                $bit = 1;
            }
            $direct = ($direct << 1) | $bit;
        }
        $dist += $direct << 4;
        $symbol = 1;
        for ($i = 0; $i < 4; $i++) {
            if ($this->bit(self::DIST_ALIGN + $symbol) === 1) {
                $symbol = ($symbol << 1) | 1;
                $dist  += 1 << $i;
            } else {
                $symbol <<= 1;
            }
        }
        return $dist & 0xFFFFFFFF;
    }

    private function tree(int $base, int $limit): int
    {
        $symbol = 1;
        do {
            $symbol = ($symbol << 1) | $this->bit($base + $symbol);
        } while ($symbol < $limit);
        return $symbol - $limit;
    }

    private function normalize(): void
    {
        if ($this->range < 0x1000000) {
            if ($this->inPos >= $this->inEnd) {
                $this->fail();
            }
            $this->range = ($this->range << 8) & 0xFFFFFFFF;
            $this->code  = (($this->code << 8) | ord($this->in[$this->inPos++])) & 0xFFFFFFFF;
        }
    }

    private function bit(int $i): int
    {
        if ($this->range < 0x1000000) {
            if ($this->inPos >= $this->inEnd) {
                $this->fail();
            }
            $this->range = ($this->range << 8) & 0xFFFFFFFF;
            $this->code  = (($this->code << 8) | ord($this->in[$this->inPos++])) & 0xFFFFFFFF;
        }
        $prob  = $this->p[$i];
        $bound = ($this->range >> 11) * $prob;
        if ($this->code < $bound) {
            $this->range = $bound;
            $this->p[$i] = $prob + ((2048 - $prob) >> 5);
            return 0;
        }
        $this->range -= $bound;
        $this->code  -= $bound;
        $this->p[$i]  = $prob - ($prob >> 5);
        return 1;
    }
}
