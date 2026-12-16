/**
 * @file tools/child_session.h
 * @brief Windows Child Session helpers extracted from BetterGI's desktop-clone support.
 *
 * The desktop-clone feature is a thin layer over Windows Child Sessions:
 *   - WTSEnableChildSessions / WTSIsChildSessionsEnabled / WTSGetChildSessionId
 *   - an RDP ActiveX host that connects with ConnectToChildSession
 *   - a temporary scheduled task with TASK_RUN_USE_SESSION_ID to start a process
 *     inside the child session
 *   - Windows Credential Manager storage for the RDP password
 *
 * This header covers the non-GUI parts shared by the host tool and future callers.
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
#include <wtsapi32.h>
// clang-format on

#include <cstdint>
#include <string>

namespace child_session {
  inline constexpr std::uint32_t invalid_session_id = 0xFFFFFFFFu;
  inline constexpr std::wstring_view default_credential_target { L"Sunshine/ChildSession" };

  struct environment_status_t {
    bool api_available = false;
    bool child_sessions_enabled = false;
    bool has_child_session_id = false;
    std::uint32_t child_session_id = invalid_session_id;
    bool elevated = false;
    bool system = false;
    bool term_service_installed = false;
    bool term_service_running = false;
    std::uint32_t term_service_state = 0;
    std::uint32_t term_service_start_type = 0;
    bool rdp_host_enabled = false;
    bool rdp_policy_present = false;
    bool rdp_policy_deny = false;
    std::uint16_t rdp_port = 3389;
    std::wstring service_dll;
    bool service_dll_type_ok = false;
    bool service_dll_hijacked = false;
    std::wstring native_service_dll;
  };

  struct credential_t {
    std::wstring username;
    std::wstring password;
  };

  struct launch_result_t {
    bool ok = false;
    DWORD error = ERROR_SUCCESS;
    long hresult = S_OK;
    std::wstring message;
  };

  bool api_available();
  bool is_child_sessions_enabled(bool &enabled, DWORD &error);
  bool enable_child_sessions(bool &already_enabled, DWORD &error);
  bool get_child_session_id(std::uint32_t &session_id, DWORD &error);
  bool is_process_elevated();
  bool is_running_as_system();
  std::uint16_t configured_rdp_port();

  environment_status_t collect_environment();

  // Start TermService if it is installed and not running (requires elevation).
  bool start_term_service(DWORD &error);

  // Write fDenyTSConnections under the Terminal Server key (requires elevation).
  bool set_rdp_host_enabled(bool enabled, DWORD &error);

  bool logoff_session(std::uint32_t session_id, bool wait, DWORD &error);

  // Windows Credential Manager (generic credential, local-machine persistence).
  // A missing credential returns false with error == ERROR_NOT_FOUND.
  bool read_credential(const std::wstring &target, credential_t &credential, DWORD &error);
  bool save_credential(const std::wstring &target, const credential_t &credential, DWORD &error);
  bool delete_credential(const std::wstring &target, DWORD &error);

  // Launch an executable in the given interactive session through a temporary
  // scheduled task using TASK_RUN_USE_SESSION_ID (the BetterGI launcher path).
  // highest selects TASK_RUN_LEVEL_HIGHEST; the caller needs elevation for that.
  launch_result_t launch_in_session(std::uint32_t session_id, const std::wstring &executable,
    const std::wstring &arguments, const std::wstring &working_directory, bool highest);

  // Query the interactive user of a session as DOMAIN\User.
  bool query_session_account(std::uint32_t session_id, std::wstring &account, DWORD &error);
  bool query_session_active(std::uint32_t session_id, bool &active, DWORD &error);

  std::wstring quote_argument(const std::wstring &argument);
  std::string to_utf8(const std::wstring &text);
}  // namespace child_session
