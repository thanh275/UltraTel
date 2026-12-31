#pragma once

#include <windows.h>
#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>
#include <memory>
#include <cstdint>
#include <shellapi.h>
#include "win32_window.h"

class FlutterWindow final : public Win32Window {
 public:
  explicit FlutterWindow(const flutter::DartProject& project);
  ~FlutterWindow() override;

 protected:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) noexcept override;

 private:
  using Value = flutter::EncodableValue;
  using Result = flutter::MethodResult<Value>;
  void Handle(const flutter::MethodCall<Value>& call, std::unique_ptr<Result> result);
  void Emit(const char* method, Value data = Value());
  void Cover();
  void Obscure(const char* event);
  bool CanShow() const;
  void Announce();
  bool Ready(const Value* arguments);
  void PasteStatus();
  void InstallTray();
  void TrayMenu();
  void Restore();
  void RequestQuit();
  flutter::DartProject project_;
  std::unique_ptr<flutter::FlutterViewController> controller_;
  std::unique_ptr<flutter::MethodChannel<Value>> bridge_;
  HWND root_ = nullptr;
  HWND view_ = nullptr;
  HWND curtain_ = nullptr;
  NOTIFYICONDATAW icon_{};
  UINT taskbar_created_ = 0;
  bool tray_ = false;
  bool session_events_ = false;
  bool locked_ = false;
  bool disconnected_ = false;
  bool parked_ = false;
  bool quitting_ = false;
  bool covered_ = true;
  bool accepting_frame_ = false;
  int64_t generation_ = 0;
  int64_t announced_ = -1;
};
