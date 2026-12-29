/*
 * nghttp2 - HTTP/2 C Library
 *
 * Copyright (c) 2013 Tatsuhiro Tsujikawa
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
 * LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
 * OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
#include "nghttp2_hd_huffman.h"

#include <string.h>
#include <assert.h>
#include <stdio.h>

#include "nghttp2_hd.h"
#include "nghttp2_net.h"
#include "nghttp2_helper.h"

size_t nghttp2_hd_huff_encode_count(const uint8_t *src, size_t len) {
  size_t i;
  size_t nbits = 0;

  for (i = 0; i < len; ++i) {
    nbits += huff_sym_table[src[i]].nbits;
  }
  /* pad the prefix of EOS (256) */
  return (nbits + 7) / 8;
}

int nghttp2_hd_huff_encode(nghttp2_bufs *bufs, const uint8_t *src,
                           size_t srclen) {
  const nghttp2_huff_sym *sym;
  const uint8_t *end = src + srclen;
  uint64_t code = 0;
  uint32_t x;
  size_t nbits = 0;
  size_t avail;
  int rv;

  avail = nghttp2_bufs_cur_avail(bufs);

  for (; src != end;) {
    sym = &huff_sym_table[*src++];
    code |= (uint64_t)sym->code << (32 - nbits);
    nbits += sym->nbits;
    if (nbits < 32) {
      continue;
    }
    if (avail >= 4) {
      x = htonl((uint32_t)(code >> 32));
      memcpy(bufs->cur->buf.last, &x, 4);
      bufs->cur->buf.last += 4;
      avail -= 4;
      code <<= 32;
      nbits -= 32;
      continue;
    }

    for (; nbits >= 8;) {
      rv = nghttp2_bufs_addb(bufs, (uint8_t)(code >> 56));
      if (rv != 0) {
        return rv;
      }
      code <<= 8;
      nbits -= 8;
    }

    avail = nghttp2_bufs_cur_avail(bufs);
  }

  for (; nbits >= 8;) {
    rv = nghttp2_bufs_addb(bufs, (uint8_t)(code >> 56));
    if (rv != 0) {
      return rv;
    }
    code <<= 8;
    nbits -= 8;
  }

  if (nbits) {
    rv = nghttp2_bufs_addb(
      bufs, (uint8_t)((uint8_t)(code >> 56) | ((1 << (8 - nbits)) - 1)));
    if (rv != 0) {
      return rv;
    }
  }

  return 0;
}

void nghttp2_hd_huff_decode_context_init(nghttp2_hd_huff_decode_context *ctx) {
  *ctx = (nghttp2_hd_huff_decode_context){0};
}

static nghttp2_ssize hd_huff_decode_fsm(nghttp2_buf *buf, const uint8_t *src,
                                        const uint8_t *end) {
  nghttp2_huff_decode t = {
    .flags = NGHTTP2_HUFF_ACCEPTED,
  };
  uint8_t c;
  size_t srclen = (size_t)(end - src);

  /* We use the decoding algorithm described in
      - http://graphics.ics.uci.edu/pub/Prefix.pdf [!!! NO LONGER VALID !!!]
      - https://ics.uci.edu/~dan/pubs/Prefix.pdf
      - https://github.com/nghttp2/nghttp2/files/15141264/Prefix.pdf */
  for (; src != end;) {
    c = *src++;
    t = huff_decode_table[t.fstate][c >> 4];
    if (t.flags & NGHTTP2_HUFF_SYM) {
      *buf->last++ = t.sym;
    }

    t = huff_decode_table[t.fstate][c & 0xF];
    if (t.flags & NGHTTP2_HUFF_SYM) {
      *buf->last++ = t.sym;
    }
  }

  if (!(t.flags & NGHTTP2_HUFF_ACCEPTED)) {
    return NGHTTP2_ERR_HEADER_COMP;
  }

  return (nghttp2_ssize)srclen;
}

static uint64_t load_uint64be(const uint8_t *src) {
  uint64_t dest;

  memcpy(&dest, src, sizeof(dest));

  return nghttp2_ntohl64(dest);
}

static size_t hpack_huffman_twlv_decode_long(uint32_t bits, uint8_t *psym) {
  size_t i;
  const nghttp2_hpack_huffman_twlv_long_code *l;

  for (i = 0; i < 14; ++i) {
    l = &hpack_huffman_twlv_long_code_table[i];

    if (bits <= l->limit) {
      *psym = hpack_huffman_twlv_long_code_syms[l->idx + ((bits - l->base) >>
                                                          (32 - l->nbits))];
      return l->nbits;
    }
  }

  /* EOS */
  return 0;
}

nghttp2_ssize nghttp2_hd_huff_decode(nghttp2_hd_huff_decode_context *ctx,
                                     nghttp2_buf *buf, const uint8_t *src,
                                     size_t srclen, int fin) {
  uint64_t bits;
  size_t nbits;
  size_t i;
  const uint8_t *end = src + srclen;
  const nghttp2_hpack_huffman_twlv_node *ent;
  uint8_t *p = buf->last;
  uint8_t sym;
  size_t nbread;
  nghttp2_huff_decode t;
  /* FSM state after r bits, indexed by (1 << r) | bits.  The first
     index is just the filler and not used. */
  static const uint8_t start[] = {
    0, 0, 1, 22, 2, 9, 23, 40, 3, 6, 10, 15, 24, 31, 41, 56,
  };
  uint64_t x;
  size_t idx, left, n;
  uint8_t r;

  if (fin && srclen < 8 && ctx->nbits == 0) {
    return hd_huff_decode_fsm(buf, src, end);
  }

  bits = ctx->bits;
  nbits = ctx->nbits;

  for (; src != end;) {
    left = (size_t)(end - src);

    if (left >= 8) {
      bits |= load_uint64be(src) >> nbits;
      src += (63 - nbits) >> 3;
      nbits |= 56;
    } else {
      if (srclen >= 8) {
        /* Load the last 8 bytes, and discard the bytes before src. */
        x = load_uint64be(end - 8) << (64 - 8 * left);
      } else {
        x = 0;

        for (i = 0; i < left; ++i) {
          x |= (uint64_t)src[i] << (56 - 8 * i);
        }
      }

      bits |= x >> nbits;
      n = nghttp2_min_size((63 - nbits) >> 3, left);
      src += n;
      nbits += 8 * n;

      /* There was room for another byte, which means that src == end.
         Otherwise, we have at least 56 bits, which are enough for the
         4 lookups below. */
      if (nbits < 56) {
        break;
      }
    }

    for (i = 0; i < 4; ++i) {
      ent = &hpack_huffman_twlv_table[bits >> 52];
      if (ent->n == 0) {
        goto long_code;
      }

      memcpy(p, ent->syms, 2);
      p += ent->n;
      bits <<= ent->nbits;
      nbits -= ent->nbits;
    }

    continue;

  long_code:
    if (nbits < 30) {
      continue;
    }

    nbread = hpack_huffman_twlv_decode_long((uint32_t)(bits >> 32), &sym);
    if (nbread == 0) {
      return NGHTTP2_ERR_HEADER_COMP;
    }

    *p++ = sym;
    bits <<= nbread;
    nbits -= nbread;
  }

  if (!fin) {
    *ctx = (nghttp2_hd_huff_decode_context){
      .bits = bits,
      .nbits = nbits,
    };

    buf->last = p;

    return (nghttp2_ssize)srclen;
  }

  /* A lookup consumes at most 12 bits.  Requiring 20 bits leaves at
     least 8 bits, which produce at least 1 more byte in the estimated
     decoded length.  Therefore, writing 2 bytes is always safe even
     if only 1 symbol is decoded.  A long code is left to FSM. */
  for (; nbits >= 20;) {
    ent = &hpack_huffman_twlv_table[bits >> 52];
    if (ent->n == 0) {
      break;
    }

    memcpy(p, ent->syms, 2);
    p += ent->n;
    bits <<= ent->nbits;
    nbits -= ent->nbits;
  }

  /* Decode the remaining bits with FSM, which also verifies the end
     of the string.  FSM processes 4 bits at a time, so consume the
     first nbits % 4 bits with the start table.  They never produce a
     symbol because the shortest code is 5 bits. */
  r = nbits & 3;
  idx = (1U << r) | (size_t)((bits >> 1) >> (63 - r));
  bits <<= r;

  t = (nghttp2_huff_decode){
    .fstate = start[idx],
    /* accepted if all r bits are 1, or r == 0 */
    .flags = (idx & (idx + 1)) == 0 ? NGHTTP2_HUFF_ACCEPTED : 0,
  };

  for (nbits >>= 2; nbits; --nbits, bits <<= 4) {
    t = huff_decode_table[t.fstate][bits >> 60];
    if (t.flags & NGHTTP2_HUFF_SYM) {
      *p++ = t.sym;
    }
  }

  if (!(t.flags & NGHTTP2_HUFF_ACCEPTED)) {
    return NGHTTP2_ERR_HEADER_COMP;
  }

  buf->last = p;

  return (nghttp2_ssize)srclen;
}
