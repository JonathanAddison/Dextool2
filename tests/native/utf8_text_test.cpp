#include "../../native/utf8_text.h"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

int main() {
  int failed = 0;
  auto check = [&](bool ok, const char* name) {
    if (!ok) { std::fprintf(stderr, "FAIL: %s\n", name); ++failed; }
  };

  std::vector<uint16_t> out;
  const std::string valid = u8"فارسی 𝕍𝑰 😀";
  check(utf8_text::toUtf16(valid, out, 1024), "decode valid UTF-8");
  const std::u16string expected = u"فارسی 𝕍𝑰 😀";
  check(out.size() == expected.size(), "UTF-16 code-unit count");
  check(std::equal(out.begin(), out.end(), expected.begin(), expected.end()), "Persian and supplementary code points preserved");

  const std::string malformed = std::string("\xF0\x28\x8C\x28", 4);
  check(utf8_text::toUtf16(malformed, out, 1024), "replace malformed UTF-8");
  const std::u16string malformedExpected = u"\uFFFD(\uFFFD(";
  check(out == std::vector<uint16_t>(malformedExpected.begin(), malformedExpected.end()), "malformed byte replacement");

  const std::string embeddedNul("A\0B", 3);
  check(utf8_text::toUtf16(embeddedNul, out, 1024), "decode embedded NUL");
  check(out == std::vector<uint16_t>{'A', 0, 'B'}, "embedded NUL preserved");

  check(!utf8_text::toUtf16(valid, out, 2), "reject over-limit input");
  check(out.empty(), "clear output on limit failure");

  std::string overlong("\xC0\xAF", 2);
  check(utf8_text::toUtf16(overlong, out, 1024), "decode overlong byte sequence");
  check(out == std::vector<uint16_t>{0xFFFD, 0xFFFD}, "reject overlong UTF-8");

  if (failed) return 1;
  std::puts("UTF-8 text conversion: PASS");
  return 0;
}
