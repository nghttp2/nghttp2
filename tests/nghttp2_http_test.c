/*
 * nghttp2 - HTTP/2 C Library
 *
 * Copyright (c) 2022 nghttp3 contributors
 * Copyright (c) 2022 nghttp2 contributors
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
#include "nghttp2_http_test.h"

#include <stdio.h>
#include <assert.h>

#include "munit.h"

#include "nghttp2_http.h"
#include "nghttp2_extpri.h"
#include "nghttp2_test_helper.h"

static const MunitTest tests[] = {
  munit_void_test(test_nghttp2_http_parse_priority),
  munit_void_test(test_nghttp2_http_on_header),
  munit_test_end(),
};

const MunitSuite http_suite = {
  .prefix = "/http",
  .tests = tests,
};

void test_nghttp2_http_parse_priority(void) {
  int rv;

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=7,i";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)7, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=0,i=?0";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)0, ==, pri.urgency);
    assert_int(0, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=3, i";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)3, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=0, i, i=?0, u=6";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)6, ==, pri.urgency);
    assert_int(0, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=0,";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=0, ";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=?1";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=?2";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=?";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=-1";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=8";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] =
      "i=?0, u=1, a=(x y z), u=2; i=?0;foo=\",,,\", i=?1;i=?0; u=6";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)2, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = {'u', '='};

    rv = nghttp2_http_parse_priority(&pri, v, sizeof(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  /* Unexpected type for i is ignored; valid u is preserved. */
  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=1, i=42";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  /* Out-of-range u is ignored; valid i is preserved. */
  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=99, i";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  /* Unexpected types (decimal, inner list, string) are ignored. */
  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=1.5, i";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=(1 2), i";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=(?1), u=2";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)2, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=\"1\", i=\"true\"";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  /* Duplicate keys: last member wins per RFC 8941 section 4.2.2; if the last
     instance is out of range or has an unexpected type, it is ignored. */
  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=1, u=99";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=99, u=1";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i, i=42";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=42, i";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  /* Dictionary syntax error still fails and leaves dest untouched. */
  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=1, u=(1 2";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=1, i=42, ";

    rv = nghttp2_http_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
    assert_uint32((uint32_t)-1, ==, pri.urgency);
    assert_int(-1, ==, pri.inc);
  }
}

void test_nghttp2_http_on_header(void) {
  static const nghttp2_session_callbacks callbacks = {0};
  static const nghttp2_frame frame = {
    .headers.hd.type = NGHTTP2_HEADERS,
  };
  nghttp2_session *session;
  nghttp2_stream *stream;
  int rv;

  {
    nghttp2_session_server_new(&session, &callbacks, NULL);
    stream = open_recv_stream(session, 1);

    rv =
      nghttp2_http_on_header(session, stream, &frame,
                             &(nghttp2_hd_nv){
                               .name = &(nghttp2_rcbuf)MAKE_RCBUF("priority"),
                               .value = &(nghttp2_rcbuf)MAKE_RCBUF("u=1"),
                               .token = NGHTTP2_TOKEN_PRIORITY,
                             },
                             /* trailer = */ 0);

    assert_int(0, ==, rv);
    assert_uint8(nghttp2_extpri_to_uint8(&(nghttp2_extpri){
                   .urgency = 1,
                 }),
                 ==, stream->http_extpri);
    assert_true(stream->http_flags & NGHTTP2_HTTP_FLAG_PRIORITY);
    assert_false(stream->http_flags & NGHTTP2_HTTP_FLAG_BAD_PRIORITY);

    nghttp2_session_del(session);
  }

  /* Invalid priority parameter is ignored; valid parameter is preserved. */
  {
    nghttp2_session_server_new(&session, &callbacks, NULL);
    stream = open_recv_stream(session, 1);

    rv =
      nghttp2_http_on_header(session, stream, &frame,
                             &(nghttp2_hd_nv){
                               .name = &(nghttp2_rcbuf)MAKE_RCBUF("priority"),
                               .value = &(nghttp2_rcbuf)MAKE_RCBUF("u=1, i=42"),
                               .token = NGHTTP2_TOKEN_PRIORITY,
                             },
                             /* trailer = */ 0);

    assert_int(0, ==, rv);
    assert_uint8(nghttp2_extpri_to_uint8(&(nghttp2_extpri){
                   .urgency = 1,
                 }),
                 ==, stream->http_extpri);
    assert_true(stream->http_flags & NGHTTP2_HTTP_FLAG_PRIORITY);
    assert_false(stream->http_flags & NGHTTP2_HTTP_FLAG_BAD_PRIORITY);

    nghttp2_session_del(session);
  }

  {
    nghttp2_session_server_new(&session, &callbacks, NULL);
    stream = open_recv_stream(session, 1);

    rv =
      nghttp2_http_on_header(session, stream, &frame,
                             &(nghttp2_hd_nv){
                               .name = &(nghttp2_rcbuf)MAKE_RCBUF("priority"),
                               .value = &(nghttp2_rcbuf)MAKE_RCBUF("u=1\r\n"),
                               .token = NGHTTP2_TOKEN_PRIORITY,
                             },
                             /* trailer = */ 0);

    assert_int(NGHTTP2_ERR_IGN_HTTP_HEADER, ==, rv);
    assert_uint8(nghttp2_extpri_to_uint8(&(nghttp2_extpri){
                   .urgency = NGHTTP2_EXTPRI_DEFAULT_URGENCY,
                 }),
                 ==, stream->http_extpri);
    assert_false(stream->http_flags & NGHTTP2_HTTP_FLAG_PRIORITY);
    assert_true(stream->http_flags & NGHTTP2_HTTP_FLAG_BAD_PRIORITY);

    nghttp2_session_del(session);
  }

  /* Too long header field value is not parsed. */
  {
    nghttp2_session_server_new(&session, &callbacks, NULL);
    stream = open_recv_stream(session, 1);

    rv = nghttp2_http_on_header(
      session, stream, &frame,
      &(nghttp2_hd_nv){
        .name = &(nghttp2_rcbuf)MAKE_RCBUF("priority"),
        .value = &(nghttp2_rcbuf)MAKE_RCBUF("u=1, a, a, a, a, a, a, a, a, a"),
        .token = NGHTTP2_TOKEN_PRIORITY,
      },
      /* trailer = */ 0);

    assert_int(0, ==, rv);
    assert_uint8(nghttp2_extpri_to_uint8(&(nghttp2_extpri){
                   .urgency = NGHTTP2_EXTPRI_DEFAULT_URGENCY,
                 }),
                 ==, stream->http_extpri);
    assert_false(stream->http_flags & NGHTTP2_HTTP_FLAG_PRIORITY);
    assert_true(stream->http_flags & NGHTTP2_HTTP_FLAG_BAD_PRIORITY);

    nghttp2_session_del(session);
  }

  {
    /* Upper-cased letter must be rejected as stream error even if it
       is preceded by another invalid character. */
    nghttp2_session_server_new(&session, &callbacks, NULL);
    stream = open_recv_stream(session, 1);

    rv = nghttp2_http_on_header(session, stream, &frame,
                                &(nghttp2_hd_nv){
                                  .name = &(nghttp2_rcbuf)MAKE_RCBUF("foo Bar"),
                                  .value = &(nghttp2_rcbuf)MAKE_RCBUF("1"),
                                  .token = -1,
                                },
                                /* trailer = */ 0);

    assert_int(NGHTTP2_ERR_HTTP_HEADER, ==, rv);

    nghttp2_session_del(session);
  }
}
