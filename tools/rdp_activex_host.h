/**
 * @file tools/rdp_activex_host.h
 * @brief Minimal Win32 OLE host for the Windows RDP ActiveX control (MsRdpClient10).
 *
 * Ported from BetterGI's RdpActiveXHost: connects to the local Child Session
 * with IMsRdpExtendedSettings::ConnectToChildSession and reports the control's
 * connection events. The host window is created on the calling thread, which
 * must be an STA with a message loop (pump()).
 */
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
  #define NOMINMAX
#endif
// clang-format off
#include <windows.h>
// clang-format on

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace child_session {
  struct rdp_host_options_t {
    int width = 1920;
    int height = 1080;
    bool smart_sizing = true;
    bool send_system_shortcuts = true;
    // BetterGI's AudioRedirectionMode values: 2 = disable remote audio, 0 = redirect to client.
    // Sunshine captures audio inside the child session, so remote audio stays disabled by default.
    bool disable_remote_audio = true;
    bool window_visible = false;
    bool has_credential = false;
    std::wstring username;
    std::wstring password;
    std::wstring credential_target = L"Sunshine/ChildSession";
    std::wstring window_title = L"Sunshine Child Session";
  };

  struct rdp_host_callbacks_t {
    std::function<void()> on_connecting;
    std::function<void()> on_connected;
    std::function<void()> on_login_complete;
    std::function<void(int reason, int extended_reason)> on_disconnected;
    std::function<void(int code)> on_fatal_error;
    std::function<void(int code)> on_logon_error;
    std::function<void(const std::wstring &message)> on_log;
  };

  struct rdp_activex_host_impl_t;

  class rdp_activex_host_t {
  public:
    rdp_activex_host_t();
    ~rdp_activex_host_t();
    rdp_activex_host_t(const rdp_activex_host_t &) = delete;
    rdp_activex_host_t &operator=(const rdp_activex_host_t &) = delete;

    bool create(const rdp_host_options_t &options, const rdp_host_callbacks_t &callbacks, std::wstring &error);
    bool connect(std::wstring &error);
    void disconnect();
    void destroy();

    // Pump pending window messages. Call from the owning STA thread.
    void pump();
    // Wait up to timeout_ms for messages and pump them.
    void wait_and_pump(DWORD timeout_ms);

    HWND window() const;
    int connected_state();
    int extended_disconnect_reason();
    std::wstring error_description(int reason, int extended_reason);
    void disable_input_window();

    // Event flags updated by the COM event sink (same thread as the message loop).
    bool login_complete() const;
    bool disconnected() const;
    int disconnect_reason() const;
    bool fatal_error() const;
    int fatal_error_code() const;
    bool logon_error() const;
    int logon_error_code() const;
    void clear_event_flags();
    bool close_requested() const;

  private:
    std::unique_ptr<rdp_activex_host_impl_t> impl_;
  };
}  // namespace child_session
