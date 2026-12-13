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
#include "nghttp2_extpri_test.h"

#include <stdio.h>

#include "munit.h"

#include "nghttp2_extpri.h"
#include "nghttp2_test_helper.h"

static const MunitTest tests[] = {
  munit_void_test(test_nghttp2_extpri_to_uint8),
  munit_void_test(test_nghttp2_extpri_parse_priority),
  munit_void_test(test_nghttp2_extpri_parse_priority2),
  munit_test_end(),
};

const MunitSuite extpri_suite = {
  .prefix = "/extpri",
  .tests = tests,
};

void test_nghttp2_extpri_to_uint8(void) {
  {
    static const nghttp2_extpri pri = {
      .urgency = 1,
    };
    assert_uint8(1, ==, nghttp2_extpri_to_uint8(&pri));
  }
  {
    static const nghttp2_extpri pri = {
      .urgency = 1,
      .inc = 1,
    };
    assert_uint8((0x80 | 1), ==, nghttp2_extpri_to_uint8(&pri));
  }
  {
    static const nghttp2_extpri pri = {
      .urgency = 7,
      .inc = 1,
    };
    assert_uint8((0x80 | 7), ==, nghttp2_extpri_to_uint8(&pri));
  }
  {
    static const nghttp2_extpri pri = {
      .urgency = 7,
    };
    assert_uint8(7, ==, nghttp2_extpri_to_uint8(&pri));
  }
}

void test_nghttp2_extpri_parse_priority(void) {
  int rv;

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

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

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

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

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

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

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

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

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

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

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=0, ";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=?1";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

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

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=?";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "i=";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=-1";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] = "u=8";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = {
      .urgency = (uint32_t)-1,
      .inc = -1,
    };
    static const uint8_t v[] =
      "i=?0, u=1, a=(x y z), u=2; i=?0;foo=\",,,\", i=?1;i=?0; u=6";

    rv = nghttp2_extpri_parse_priority(&pri, v, nghttp2_strlen_lit(v));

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

    rv = nghttp2_extpri_parse_priority(&pri, v, sizeof(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }
}

void test_nghttp2_extpri_parse_priority2(void) {
  static const nghttp2_extpri defpri = {
    .urgency = NGHTTP2_EXTPRI_DEFAULT_URGENCY,
  };
  int rv;

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32(defpri.urgency, ==, pri.urgency);
    assert_int(defpri.inc, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=7,i";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)7, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=0,i=?0";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)0, ==, pri.urgency);
    assert_int(0, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=3, i";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)3, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=0, i, i=?0, u=6";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)6, ==, pri.urgency);
    assert_int(0, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=0,";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=0, ";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32(defpri.urgency, ==, pri.urgency);
    assert_int(defpri.inc, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "i=?1";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32(defpri.urgency, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "i=?2";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "i=?";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "i=";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=-1";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32(defpri.urgency, ==, pri.urgency);
    assert_int(defpri.inc, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = "u=8";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32(defpri.urgency, ==, pri.urgency);
    assert_int(defpri.inc, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] =
      "i=?0, u=1, a=(x y z), u=2; i=?0;foo=\",,,\", i=?1;i=?0; u=6";

    rv =
      nghttp2_extpri_parse_priority2(&pri, &defpri, v, nghttp2_strlen_lit(v));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)2, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }

  {
    nghttp2_extpri pri = defpri;
    static const uint8_t v[] = {'u', '='};

    rv = nghttp2_extpri_parse_priority2(&pri, &defpri, v, sizeof(v));

    assert_int(NGHTTP2_ERR_INVALID_ARGUMENT, ==, rv);
  }

  {
    nghttp2_extpri ini = {
      .urgency = 5,
      .inc = 1,
    };
    nghttp2_extpri pri = ini;
    static const char *v[] = {
      "u=1,i=?0",
      "u=8",
      "i=1",
    };

    rv = nghttp2_extpri_parse_priority2(&pri, &ini, (const uint8_t *)v[0],
                                        strlen(v[0]));

    assert_int(0, ==, rv);
    assert_uint32((uint32_t)1, ==, pri.urgency);
    assert_int(0, ==, pri.inc);

    rv = nghttp2_extpri_parse_priority2(&pri, &ini, (const uint8_t *)v[1],
                                        strlen(v[1]));

    assert_int(0, ==, rv);
    assert_uint32(5, ==, pri.urgency);
    assert_int(0, ==, pri.inc);

    rv = nghttp2_extpri_parse_priority2(&pri, &ini, (const uint8_t *)v[2],
                                        strlen(v[2]));

    assert_int(0, ==, rv);
    assert_uint32(5, ==, pri.urgency);
    assert_int(1, ==, pri.inc);
  }
}
