#include <windows.h>
#include <cstdlib>
#include <flutter/dart_project.h>
#include "flutter_window.h"

// Compiled APIs only. Paired installation requires an independent signed
// owner. Ordinary launch, message handling and private parking stay unchanged.
#include "catalog_seal.h"
#include "device_proof.h"
#include "journal_owner.h"

namespace {
int RunClient() {
  flutter::DartProject project(L"data");
  FlutterWindow window(project);
  if (!window.Create(L"UltraTel", {20, 20}, {1160, 760})) return EXIT_FAILURE;
  // WM_CLOSE parks the same engine; WM_DESTROY ends the message loop.
  window.SetQuitOnClose(true);
  MSG message{};
  BOOL received;
  while ((received = GetMessageW(&message, nullptr, 0, 0)) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }
  return received == -1 ? EXIT_FAILURE : EXIT_SUCCESS;
}
}  // namespace

// Same Win32 entry ABI as the SDK declaration. The runner uses none of
// the incoming process arguments for installation or private credentials.
int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
  if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return EXIT_FAILURE;
  const int result = RunClient();
  CoUninitialize();
  return result;
}
