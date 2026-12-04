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
#ifndef HASH_H
#define HASH_H

#include "nghttp2_config.h"

#include <ranges>
#include <utility>
#include <expected>
#include <span>

#include "ssl_compat.h"

#ifdef NGHTTP2_OPENSSL_IS_WOLFSSL
#  include <wolfssl/options.h>
#  include <wolfssl/openssl/evp.h>
#else // !defined(NGHTTP2_OPENSSL_IS_WOLFSSL)
#  include <openssl/evp.h>
#endif // !defined(NGHTTP2_OPENSSL_IS_WOLFSSL)

#include "tls.h"
#include "errors.h"
#include "template.h"

namespace nghttp2 {

namespace hash {

enum class Algorithm {
  SHA256,
};

struct Hash {
  Hash(Algorithm algo) {
    switch (algo) {
    case Algorithm::SHA256:
      meth_ = tls::sha256();
      break;
    }
  }

  ~Hash() {
    if (ctx_) {
      EVP_MD_CTX_free(ctx_);
    }
  }

  Hash(const Hash &other) = delete;
  Hash &operator=(const Hash &other) = delete;

  Hash(Hash &&other) noexcept {
    meth_ = other.meth_;
    ctx_ = std::exchange(other.ctx_, nullptr);
  }

  Hash &operator=(Hash &&other) noexcept {
    if (this == &other) {
      return *this;
    }

    if (ctx_) {
      EVP_MD_CTX_free(ctx_);
    }

    meth_ = other.meth_;
    ctx_ = std::exchange(other.ctx_, nullptr);

    return *this;
  }

  std::expected<void, Error> init() {
    auto ctx = EVP_MD_CTX_new();
    if (!ctx) {
      return std::unexpected{Error::CRYPTO};
    }

    if (!EVP_DigestInit_ex(ctx, meth_, nullptr)) {
      EVP_MD_CTX_free(ctx);
      return std::unexpected{Error::CRYPTO};
    }

    if (ctx_) {
      EVP_MD_CTX_free(ctx_);
    }

    ctx_ = ctx;

    return {};
  }

  template <std::ranges::contiguous_range R>
  requires std::ranges::sized_range<R>
  std::expected<void, Error> update(R &&r) {
    if (!ctx_) {
      return std::unexpected{Error::CRYPTO};
    }

    auto s = as_uint8_span(std::span{r});

    if (!EVP_DigestUpdate(ctx_, std::ranges::data(s), std::ranges::size(s))) {
      return std::unexpected{Error::CRYPTO};
    }

    return {};
  }

  template <std::ranges::contiguous_range R>
  requires std::ranges::sized_range<R>
  std::expected<void, Error> digest(R &&dest) {
    if (!ctx_) {
      return std::unexpected{Error::CRYPTO};
    }

    auto s = as_writable_uint8_span(std::span{dest});
    if (std::ranges::size(s) < digest_size()) {
      return std::unexpected{Error::CRYPTO};
    }

    unsigned int len;

    if (!EVP_DigestFinal_ex(ctx_, std::ranges::data(s), &len)) {
      return std::unexpected{Error::CRYPTO};
    }

    return {};
  }

  size_t digest_size() const { return static_cast<size_t>(EVP_MD_size(meth_)); }

private:
  const EVP_MD *meth_;
  EVP_MD_CTX *ctx_{};
};

std::expected<Hash, Error> sha256();

} // namespace hash

} // namespace nghttp2

#endif // !defined(HASH_H)
