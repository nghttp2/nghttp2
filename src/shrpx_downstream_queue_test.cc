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
#include "shrpx_downstream_queue_test.h"

#include "shrpx_downstream_queue.h"
#include "shrpx_downstream.h"

using namespace std::literals;

namespace shrpx {

namespace {
const MunitTest tests[]{
  munit_void_test(test_downstream_queue_make_host_key),
  munit_test_end(),
};
} // namespace

const MunitSuite downstream_queue_suite{
  .prefix = "/downstream_queue",
  .tests = tests,
};

void test_downstream_queue_make_host_key(void) {
  {
    // All hosts are treated as the same.
    DownstreamQueue q{1, true};

    assert_stdsv_equal(""sv, q.make_host_key("example.com:8080"sv));
  }

  DownstreamQueue q{1, false};

  assert_stdsv_equal("example.com"sv, q.make_host_key("example.com"sv));
  assert_stdsv_equal("example.com"sv, q.make_host_key("example.com:8080"sv));
  assert_stdsv_equal("example.com"sv, q.make_host_key("example.com."sv));
  assert_stdsv_equal("example.com"sv, q.make_host_key("example.com.:8080"sv));
  assert_stdsv_equal("[::1]"sv, q.make_host_key("[::1]"sv));
  assert_stdsv_equal("[::1]"sv, q.make_host_key("[::1]:8080"sv));
  assert_stdsv_equal(""sv, q.make_host_key(""sv));
  assert_stdsv_equal(""sv, q.make_host_key(":8080"sv));
  assert_stdsv_equal(""sv, q.make_host_key("[::1"sv));

  auto downstream = std::make_unique<Downstream>(nullptr, nullptr, 1);
  auto d = downstream.get();

  d->request().authority = "example.com"sv;
  q.add_pending(std::move(downstream));

  assert_true(q.can_activate("example.com"sv));

  q.mark_active(d);

  // Different spellings of the same host share the limit.
  assert_false(q.can_activate("example.com"sv));
  assert_false(q.can_activate("EXAMPLE.com"sv));
  assert_false(q.can_activate("example.com:8080"sv));
  assert_false(q.can_activate("Example.Com.:8080"sv));
  assert_true(q.can_activate("example.org"sv));

  downstream = std::make_unique<Downstream>(nullptr, nullptr, 3);

  auto blocked = downstream.get();

  blocked->request().authority = "EXAMPLE.COM:8080"sv;
  q.add_pending(std::move(downstream));
  q.mark_blocked(blocked);

  assert_ptr_equal(blocked, q.remove_and_get_blocked(d));

  q.mark_active(blocked);

  assert_false(q.can_activate("example.com"sv));
  assert_null(q.remove_and_get_blocked(blocked));
  assert_true(q.can_activate("example.com"sv));
}

} // namespace shrpx
