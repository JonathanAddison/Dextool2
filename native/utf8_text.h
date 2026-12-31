#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace utf8_text {

// Decode ordinary UTF-8 into UTF-16 code units. JNI NewStringUTF accepts Modified
// UTF-8 instead, so network/application strings must use NewString with this output.
// Invalid input is preserved deterministically with U+FFFD, one offending byte at a time.
inline bool toUtf16(std::string_view src, std::vector<uint16_t>& out, size_t maxBytes) {
  out.clear();
  if (src.size() > maxBytes) return false;
  out.reserve(src.size());
  size_t i = 0;
  while (i < src.size()) {
    const uint8_t c0 = static_cast<uint8_t>(src[i]);
    uint32_t cp = 0;
    size_t n = 0;
    if (c0 < 0x80) { cp = c0; n = 1; }
    else if (c0 >= 0xC2 && c0 <= 0xDF) { cp = c0 & 0x1F; n = 2; }
    else if (c0 >= 0xE0 && c0 <= 0xEF) { cp = c0 & 0x0F; n = 3; }
    else if (c0 >= 0xF0 && c0 <= 0xF4) { cp = c0 & 0x07; n = 4; }
    else { out.push_back(0xFFFD); ++i; continue; }

    if (i + n > src.size()) { out.push_back(0xFFFD); ++i; continue; }
    bool valid = true;
    for (size_t j = 1; j < n; ++j) {
      const uint8_t cx = static_cast<uint8_t>(src[i + j]);
      if ((cx & 0xC0) != 0x80) { valid = false; break; }
      cp = (cp << 6) | (cx & 0x3F);
    }
    if (!valid || (n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) ||
        (n == 4 && cp < 0x10000) || cp > 0x10FFFF ||
        (cp >= 0xD800 && cp <= 0xDFFF)) {
      out.push_back(0xFFFD);
      ++i;
      continue;
    }

    if (cp <= 0xFFFF) out.push_back(static_cast<uint16_t>(cp));
    else {
      cp -= 0x10000;
      out.push_back(static_cast<uint16_t>(0xD800 + (cp >> 10)));
      out.push_back(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
    }
    i += n;
  }
  return true;
}

}  // namespace utf8_text
