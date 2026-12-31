#include "shell_inputs.h"

#include <wincodec.h>
#include <wrl/client.h>
#include <cwchar>
#include <utility>

namespace shell {
namespace {
using Microsoft::WRL::ComPtr;
constexpr wchar_t kRun[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kName[] = L"UltraTel";
constexpr DWORD kImageLimit = 16 * 1024 * 1024;

std::wstring StartupCommand() {
  wchar_t path[261]{};
  const DWORD n = GetModuleFileNameW(nullptr, path, 261);
  if (!n || n > 258 || path[1] != L':') return {};
  return L"\"" + std::wstring(path, n) + L"\"";
}

UINT PngFormat() {
  static const UINT id = RegisterClipboardFormatW(L"PNG");
  return id;
}

std::vector<uint8_t> ReadPng() {
  const UINT id = PngFormat();
  if (!id || !IsClipboardFormatAvailable(id)) return {};
  HGLOBAL data = static_cast<HGLOBAL>(GetClipboardData(id));
  const SIZE_T length = data ? GlobalSize(data) : 0;
  if (length < 8 || length > kImageLimit) return {};
  auto bytes = static_cast<const uint8_t*>(GlobalLock(data));
  if (!bytes) return {};
  std::vector<uint8_t> result(bytes, bytes + length);
  GlobalUnlock(data);
  if (result[0] != 137 || result[1] != 'P' || result[2] != 'N' || result[3] != 'G') return {};
  return result;
}

// CF_BITMAP is also synthesized by Windows for CF_DIB/CF_DIBV5. Never own
// or delete the clipboard handle; encode a bounded frame into an in-memory PNG.
std::vector<uint8_t> ReadBitmap() {
  HBITMAP bitmap = static_cast<HBITMAP>(GetClipboardData(CF_BITMAP));
  BITMAP info{};
  if (!bitmap || !GetObjectW(bitmap, static_cast<int>(sizeof(info)), &info) || info.bmWidth <= 0 ||
      info.bmHeight <= 0 || info.bmWidth > 16000000 / info.bmHeight)
    return {};
  ComPtr<IWICImagingFactory> factory;
  ComPtr<IWICBitmap> source;
  ComPtr<IStream> stream;
  ComPtr<IWICBitmapEncoder> encoder;
  ComPtr<IWICBitmapFrameEncode> frame;
  if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                              IID_PPV_ARGS(factory.GetAddressOf()))) ||
      FAILED(factory->CreateBitmapFromHBITMAP(bitmap, nullptr, WICBitmapIgnoreAlpha, &source)) ||
      FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) ||
      FAILED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) ||
      FAILED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache)) ||
      FAILED(encoder->CreateNewFrame(&frame, nullptr)) || FAILED(frame->Initialize(nullptr)) ||
      FAILED(frame->WriteSource(source.Get(), nullptr)) || FAILED(frame->Commit()) ||
      FAILED(encoder->Commit()))
    return {};
  STATSTG stat{};
  if (FAILED(stream->Stat(&stat, STATFLAG_NONAME)) || !stat.cbSize.QuadPart ||
      stat.cbSize.QuadPart > kImageLimit || FAILED(stream->Seek({}, STREAM_SEEK_SET, nullptr)))
    return {};
  std::vector<uint8_t> encoded(stat.cbSize.LowPart);
  ULONG read = 0;
  if (FAILED(stream->Read(encoded.data(), stat.cbSize.LowPart, &read)) ||
      read != stat.cbSize.LowPart)
    return {};
  return encoded;
}
}  // namespace

std::optional<bool> GetStartup() {
  const auto expected = StartupCommand();
  if (expected.empty()) return std::nullopt;
  wchar_t value[261]{};
  DWORD bytes = static_cast<DWORD>(sizeof(value));
  const LSTATUS status =
      RegGetValueW(HKEY_CURRENT_USER, kRun, kName, RRF_RT_REG_SZ, nullptr, value, &bytes);
  if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return false;
  // Refuse to overwrite/remove a registration belonging to a different binary.
  if (status != ERROR_SUCCESS || expected != value ||
      bytes != (expected.size() + 1) * sizeof(wchar_t)) {
    return std::nullopt;
  }
  return true;
}

bool SetStartup(bool enabled) {
  const auto before = GetStartup();
  if (!before) return false;
  if (*before == enabled) return true;
  const auto command = StartupCommand();
  if (command.empty()) return false;
  const LSTATUS status =
      enabled ? RegSetKeyValueW(HKEY_CURRENT_USER, kRun, kName, REG_SZ, command.c_str(),
                                static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)))
              : RegDeleteKeyValueW(HKEY_CURRENT_USER, kRun, kName);
  return status == ERROR_SUCCESS && GetStartup() == enabled;
}

bool HasImage() {
  return (PngFormat() && IsClipboardFormatAvailable(PngFormat())) ||
         IsClipboardFormatAvailable(CF_BITMAP) || IsClipboardFormatAvailable(CF_DIB) ||
         IsClipboardFormatAvailable(CF_DIBV5);
}

std::vector<uint8_t> Paste(HWND owner) {
  if (!HasImage() || !OpenClipboard(owner)) return {};
  auto result = ReadPng();
  if (result.empty()) result = ReadBitmap();
  CloseClipboard();
  return result;
}

std::vector<std::string> DroppedFiles(HDROP drop) {
  const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
  if (!count || count > 64) return {};
  std::vector<std::string> files;
  for (UINT i = 0; i < count; ++i) {
    const UINT n = DragQueryFileW(drop, i, nullptr, 0);
    if (n < 4 || n >= 32767) return {};
    std::wstring path(n + 1, L'\0');
    if (DragQueryFileW(drop, i, path.data(), n + 1) != n) return {};
    path.resize(n);
    if (path[1] != L':' || path[2] != L'\\' || path.find(L':', 2) != std::wstring::npos) return {};
    const auto root = path.substr(0, 3);
    const UINT type = GetDriveTypeW(root.c_str());
    if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE) return {};
    const DWORD flags = GetFileAttributesW(path.c_str());
    if (flags == INVALID_FILE_ATTRIBUTES ||
        (flags & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
      return {};
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
                                         static_cast<int>(n), nullptr, 0, nullptr, nullptr);
    if (!size) return {};
    std::string utf8(static_cast<size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(n),
                            utf8.data(), size, nullptr, nullptr) != size)
      return {};
    files.push_back(std::move(utf8));
  }
  return files;
}
}  // namespace shell
