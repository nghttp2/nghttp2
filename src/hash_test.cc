/*
 * nghttp2 - HTTP/2 C Library
 *
 * Copyright (c) 2026 nghttp2 contributors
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
#include "hash_test.h"

#include <nghttp2/nghttp2.h>

#include "hash.h"
#include "util.h"

using namespace std::literals;

namespace nghttp2 {

namespace {
const MunitTest tests[]{
  munit_void_test(test_hash_digest),
  munit_test_end(),
};
} // namespace

const MunitSuite hash_suite{
  .prefix = "/hash",
  .tests = tests,
};

void test_hash_digest(void) {
  {
    auto maybe_h = hash::sha256();

    assert_ok(maybe_h);

    auto h = std::move(*maybe_h);

    assert_eq(32, h.digest_size());
    assert_ok(h.update("hello"sv));
    assert_ok(h.update(" "sv));
    assert_ok(h.update("world"sv));

    std::array<uint8_t, 32> digest;

    assert_ok(h.digest(digest));
    assert_eq(
      "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"sv,
      util::format_hex(digest));
  }

  {
    auto maybe_h = hash::sha256();

    assert_ok(maybe_h);

    auto h = std::move(*maybe_h);

    assert_eq(32, h.digest_size());
    assert_ok(h.update("hello"sv));

    std::array<uint8_t, 31> digest;

    assert_err(Error::CRYPTO, h.digest(digest));
  }
}

} // namespace nghttp2
