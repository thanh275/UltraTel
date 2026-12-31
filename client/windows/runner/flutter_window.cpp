#include "flutter_window.h"
#include <flutter/method_result_functions.h>
#include <dwmapi.h>
#include <wtsapi32.h>
#include <variant>
#include <cwchar>
#include <utility>
#include "flutter/generated_plugin_registrant.h"
#include "resource.h"
#include "shell_inputs.h"

namespace {
constexpr UINT kTray = WM_APP + 71;
constexpr UINT kVisible = WM_APP + 72;
constexpr UINT kTerminate = WM_APP + 73;
constexpr UINT_PTR kQuitTimer = 741;
constexpr UINT kRestore = 101;
constexpr UINT kQuit = 102;
}  // namespace

FlutterWindow::FlutterWindow(const flutter::DartProject& project) : project_(project) {}
FlutterWindow::~FlutterWindow() { Destroy(); }

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) return false;
  root_ = GetHandle();
  const RECT frame = GetClientArea();
  controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  if (!controller_->engine() || !controller_->view()) return false;
  RegisterPlugins(controller_->engine());
  view_ = controller_->view()->GetNativeWindow();
  SetChildContent(view_);
  SetWindowLongPtrW(view_, GWL_STYLE, GetWindowLongPtrW(view_, GWL_STYLE) | WS_CLIPSIBLINGS);
  curtain_ = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_BLACKRECT | WS_CLIPSIBLINGS, 0, 0,
                             frame.right, frame.bottom, root_, nullptr, GetModuleHandleW(nullptr),
                             nullptr);
  if (!curtain_) return false;
  Cover();
  bridge_ = std::make_unique<flutter::MethodChannel<Value>>(
      controller_->engine()->messenger(), "app.ultratel/window",
      &flutter::StandardMethodCodec::GetInstance());
  bridge_->SetMethodCallHandler([this](const auto& call, std::unique_ptr<Result> result) {
    Handle(call, std::move(result));
  });
  taskbar_created_ = RegisterWindowMessageW(L"TaskbarCreated");
  InstallTray();
  session_events_ = WTSRegisterSessionNotification(root_, NOTIFY_FOR_THIS_SESSION) != FALSE;
  if (!session_events_) return false;  // No unprotected session without a lock signal.
  AddClipboardFormatListener(root_);
  DragAcceptFiles(root_, TRUE);
  Show();
  Announce();
  controller_->ForceRedraw();
  return true;
}

void FlutterWindow::OnDestroy() {
  if (root_) {
    KillTimer(root_, kQuitTimer);
    DragAcceptFiles(root_, FALSE);
    RemoveClipboardFormatListener(root_);
    if (session_events_) WTSUnRegisterSessionNotification(root_);
    if (tray_) Shell_NotifyIconW(NIM_DELETE, &icon_);
  }
  if (bridge_) bridge_->SetMethodCallHandler(nullptr);
  bridge_.reset();
  root_ = nullptr;
  view_ = nullptr;
  curtain_ = nullptr;
  controller_.reset();
  Win32Window::OnDestroy();
}

void FlutterWindow::Emit(const char* method, Value data) {
  if (bridge_) bridge_->InvokeMethod(method, std::make_unique<Value>(std::move(data)));
}

void FlutterWindow::Cover() {
  covered_ = true;
  EnableWindow(view_, FALSE);
  const RECT rect = GetClientArea();
  SetWindowPos(curtain_, HWND_TOP, 0, 0, rect.right, rect.bottom, SWP_SHOWWINDOW | SWP_NOACTIVATE);
  SetWindowDisplayAffinity(root_, WDA_MONITOR);
  RedrawWindow(curtain_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ERASE);
  DwmFlush();
}

void FlutterWindow::Obscure(const char* event) {
  ++generation_;
  announced_ = -1;
  accepting_frame_ = false;
  Cover();
  Emit(event);
}

bool FlutterWindow::CanShow() const {
  return root_ && IsWindowVisible(root_) && !IsIconic(root_) && !locked_ && !disconnected_ &&
         !parked_ && !quitting_;
}

void FlutterWindow::Announce() {
  if (!bridge_ || !covered_ || !CanShow() || announced_ == generation_) return;
  const int64_t current = generation_;
  announced_ = current;
  bridge_->InvokeMethod("visible", std::make_unique<Value>(current),
                        std::make_unique<flutter::MethodResultFunctions<Value>>(
                            [this, current](const Value*) {
                              if (announced_ == current) accepting_frame_ = true;
                            },
                            nullptr, nullptr));
}

bool FlutterWindow::Ready(const Value* arguments) {
  if (!CanShow() || announced_ != generation_) return false;
  if (!arguments || arguments->IsNull()) {
    if (generation_ != 0 && !accepting_frame_) return false;
  } else if (arguments->TryGetLongValue() != generation_) {
    return false;
  }
  if (!covered_) return true;
  const int64_t current = generation_;
  // Remove the native curtain only after the replacement frame is rasterized.
  controller_->engine()->SetNextFrameCallback([this, current]() {
    if (generation_ != current || !CanShow()) return;
    covered_ = false;
    ShowWindow(curtain_, SW_HIDE);
    EnableWindow(view_, TRUE);
    SetWindowDisplayAffinity(root_, WDA_NONE);
    if (GetForegroundWindow() == root_) SetFocus(view_);
    PasteStatus();
  });
  controller_->ForceRedraw();
  return true;
}

void FlutterWindow::PasteStatus() {
  if (CanShow() && !covered_ && GetForegroundWindow() == root_) {
    Emit("pasteReady", Value(shell::HasImage()));
  }
}

void FlutterWindow::Handle(const flutter::MethodCall<Value>& call, std::unique_ptr<Result> result) {
  const auto& method = call.method_name();
  const Value* arg = call.arguments();
  if (method == "ready") {
    result->Success(Value(Ready(arg)));
  } else if (method == "getStartup") {
    auto status = shell::GetStartup();
    if (status)
      result->Success(Value(*status));
    else
      result->Error("startup_unavailable", "UltraTel");
  } else if (method == "startup") {
    const auto requested = arg ? std::get_if<bool>(arg) : nullptr;
    result->Success(Value(requested && CanShow() && !covered_ && shell::SetStartup(*requested)));
  } else if (method == "paste") {
    if (!CanShow() || covered_ || GetForegroundWindow() != root_) {
      result->Success();
      return;
    }
    const auto current = generation_;
    auto data = shell::Paste(root_);
    if (data.empty() || current != generation_ || covered_ || !CanShow())
      result->Success();
    else
      result->Success(Value(std::move(data)));
  } else if (method == "quit") {
    quitting_ = true;
    Cover();
    result->Success(Value(true));
    PostMessageW(root_, kTerminate, 0, 0);
  } else {
    result->NotImplemented();
  }
}

void FlutterWindow::InstallTray() {
  icon_.cbSize = static_cast<DWORD>(sizeof(icon_));
  icon_.hWnd = root_;
  icon_.uID = 1;
  icon_.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  icon_.uCallbackMessage = kTray;
  icon_.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_APP_ICON));
  wcscpy_s(icon_.szTip, L"UltraTel");
  tray_ = Shell_NotifyIconW(NIM_ADD, &icon_) != FALSE;
  if (!tray_ && parked_) Restore();
}

void FlutterWindow::TrayMenu() {
  HMENU menu = CreatePopupMenu();
  if (!menu) return;
  const bool vi = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_VIETNAMESE;
  AppendMenuW(menu, MF_STRING, kRestore, vi ? L"Mở UltraTel" : L"Open UltraTel");
  AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu, MF_STRING, kQuit, vi ? L"Thoát UltraTel" : L"Quit UltraTel");
  POINT point{};
  GetCursorPos(&point);
  SetForegroundWindow(root_);
  const int command =
      TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, 0, root_, nullptr);
  DestroyMenu(menu);
  PostMessageW(root_, WM_NULL, 0, 0);
  if (command == static_cast<int>(kRestore)) Restore();
  if (command == static_cast<int>(kQuit)) RequestQuit();
}

void FlutterWindow::Restore() {
  if (quitting_) return;
  parked_ = false;
  ShowWindow(root_, SW_RESTORE);
  SetForegroundWindow(root_);
  Announce();
}

void FlutterWindow::RequestQuit() {
  if (quitting_) return;
  quitting_ = true;
  Obscure("quit");
  if (!SetTimer(root_, kQuitTimer, 2000, nullptr)) PostMessageW(root_, kTerminate, 0, 0);
}

LRESULT FlutterWindow::MessageHandler(HWND hwnd, UINT message, WPARAM wparam,
                                      LPARAM lparam) noexcept {
  if (bridge_ && taskbar_created_ != 0 && message == taskbar_created_) {
    InstallTray();
    return 0;
  }
  if (bridge_) {
    switch (message) {
      case WM_CLOSE:
        if (!quitting_) {
          parked_ = tray_;
          Obscure("closed");
          ShowWindow(hwnd, tray_ ? SW_HIDE : SW_MINIMIZE);
        }
        return 0;
      case WM_SYSCOMMAND:
        if ((wparam & 0xFFF0) == SC_MINIMIZE && !covered_) Obscure("minimized");
        break;
      case WM_WINDOWPOSCHANGING: {
        const auto* pos = reinterpret_cast<const WINDOWPOS*>(lparam);
        if (pos && (pos->flags & SWP_HIDEWINDOW) && !parked_ && !quitting_ && announced_ >= 0) {
          Obscure("hidden");
        }
        break;
      }
      case WM_WINDOWPOSCHANGED: {
        const auto* pos = reinterpret_cast<const WINDOWPOS*>(lparam);
        if (pos && (pos->flags & SWP_SHOWWINDOW)) PostMessageW(hwnd, kVisible, 0, 0);
        break;
      }
      case WM_SHOWWINDOW:
        if (!wparam && !parked_ && !quitting_ && announced_ >= 0) Obscure("hidden");
        if (wparam) PostMessageW(hwnd, kVisible, 0, 0);
        break;
      case WM_SIZE:
        if (wparam == SIZE_MINIMIZED) {
          if (announced_ >= 0) Obscure("minimized");
        } else {
          if (covered_) Cover();
          PostMessageW(hwnd, kVisible, 0, 0);
        }
        break;
      case WM_WTSSESSION_CHANGE:
        if (wparam == WTS_SESSION_LOCK || wparam == WTS_REMOTE_DISCONNECT ||
            wparam == WTS_CONSOLE_DISCONNECT) {
          if (wparam == WTS_SESSION_LOCK)
            locked_ = true;
          else
            disconnected_ = true;
          Obscure("screenLock");
        } else if (wparam == WTS_SESSION_UNLOCK || wparam == WTS_REMOTE_CONNECT ||
                   wparam == WTS_CONSOLE_CONNECT) {
          if (wparam == WTS_SESSION_UNLOCK)
            locked_ = false;
          else
            disconnected_ = false;
          Announce();
        }
        break;
      case WM_ACTIVATE:
        if (LOWORD(wparam) != WA_INACTIVE) PasteStatus();
        break;
      case WM_CLIPBOARDUPDATE:
        PasteStatus();
        return 0;
      case WM_DROPFILES: {
        HDROP drop = reinterpret_cast<HDROP>(wparam);
        const auto current = generation_;
        flutter::EncodableList paths;
        if (!covered_ && CanShow()) {
          for (const auto& path : shell::DroppedFiles(drop)) paths.emplace_back(path);
        }
        DragFinish(drop);
        if (current == generation_ && !paths.empty() && !covered_ && CanShow())
          Emit("drop", Value(std::move(paths)));
        return 0;
      }
      case kTray:
        if (lparam == WM_LBUTTONUP) Restore();
        if (lparam == WM_RBUTTONUP || lparam == WM_CONTEXTMENU) TrayMenu();
        return 0;
      case kVisible:
        Announce();
        return 0;
      case WM_TIMER:
        if (wparam != kQuitTimer || !quitting_) break;
        [[fallthrough]];
      case kTerminate:
        if (quitting_) DestroyWindow(hwnd);
        return 0;
      case WM_FONTCHANGE:
        controller_->engine()->ReloadSystemFonts();
        break;
    }
  }
  if (controller_ && message != WM_DESTROY) {
    const auto reply = controller_->HandleTopLevelWindowProc(hwnd, message, wparam, lparam);
    if (reply) return *reply;
  }
  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
