#pragma once
#include <windows.h>
#include <shellapi.h>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace shell {
std::optional<bool> GetStartup();
bool SetStartup(bool enabled);
bool HasImage();
std::vector<uint8_t> Paste(HWND owner);
std::vector<std::string> DroppedFiles(HDROP drop);
}  // namespace shell
