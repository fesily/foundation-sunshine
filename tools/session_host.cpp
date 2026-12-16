/**
 * @file tools/session_host.cpp
 * @brief CLI for the Windows Child Session host extracted from BetterGI.
 *
 * Commands:
 *   status                 print environment facts (read-only)
 *   enable                 enable Windows Child Sessions (WTSEnableChildSessions)
 *   prepare [--enable-rdp] enable child sessions, start TermService, optionally enable RDP host
 *   credential status|save <user>|clear [--target <name>]
 *   host [options]         host MsRdpClient10, establish the child session, print events and child_session_id
 *   launch [--limited] [--workdir <dir>] <session-id> <exe> [args...]
 *   logoff <session-id> [--wait]
 */
#ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
  #define NOMINMAX
#endif
// clang-format off
#include <windows.h>
#include <shellapi.h>
// clang-format on

#include "tools/child_session.h"
#include "tools/rdp_activex_host.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

using namespace child_session;

namespace {
  std::atomic<bool> g_stop_requested { false };

  BOOL WINAPI
  console_ctrl_handler(DWORD type) {
    switch (type) {
      case CTRL_C_EVENT:
      case CTRL_BREAK_EVENT:
      case CTRL_CLOSE_EVENT:
      case CTRL_LOGOFF_EVENT:
      case CTRL_SHUTDOWN_EVENT:
        g_stop_requested.store(true);
        return TRUE;
      default:
        return FALSE;
    }
  }

  void
  emit(const std::string &line) {
    std::string safe = line;
    for (char &ch : safe) {
      if (ch == '\r' || ch == '\n') {
        ch = ' ';
      }
    }
    std::fputs(safe.c_str(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
  }

  void
  emit_kv(const char *key, const std::wstring &value) {
    emit(std::string(key) + "=" + to_utf8(value));
  }

  void
  emit_kv(const char *key, const char *value) {
    emit(std::string(key) + "=" + value);
  }

  void
  emit_kv(const char *key, long long value) {
    emit(std::string(key) + "=" + std::to_string(value));
  }

  std::wstring
  utf8_to_wide(const std::string &text) {
    if (text.empty()) {
      return {};
    }
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
      static_cast<int>(text.size()), nullptr, 0);
    UINT code_page = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (needed <= 0) {
      code_page = CP_ACP;
      flags = 0;
      needed = MultiByteToWideChar(code_page, flags, text.data(), static_cast<int>(text.size()), nullptr, 0);
      if (needed <= 0) {
        return {};
      }
    }
    std::wstring result(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(code_page, flags, text.data(), static_cast<int>(text.size()), result.data(), needed);
    return result;
  }

  bool
  parse_u32(const std::wstring &text, std::uint32_t &value) {
    if (text.empty() || text[0] == L'-') {
      return false;
    }
    wchar_t *end = nullptr;
    errno = 0;
    const unsigned long parsed = wcstoul(text.c_str(), &end, 0);
    if (errno != 0 || end == text.c_str() || *end != L'\0' || parsed > 0xFFFFFFFEul) {
      return false;
    }
    value = static_cast<std::uint32_t>(parsed);
    return true;
  }

  bool
  parse_int(const std::wstring &text, int &value) {
    if (text.empty()) {
      return false;
    }
    wchar_t *end = nullptr;
    errno = 0;
    const long parsed = wcstol(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str() || *end != L'\0' || parsed < -100000 || parsed > 100000) {
      return false;
    }
    value = static_cast<int>(parsed);
    return true;
  }

  void
  print_environment(const environment_status_t &status) {
    emit_kv("api_available", status.api_available ? "1" : "0");
    emit_kv("child_sessions_enabled", status.child_sessions_enabled ? "1" : "0");
    if (status.has_child_session_id) {
      emit_kv("child_session_id", static_cast<long long>(status.child_session_id));
    }
    else {
      emit("child_session_id=-");
    }
    emit_kv("elevated", status.elevated ? "1" : "0");
    emit_kv("system", status.system ? "1" : "0");
    emit_kv("term_service_installed", status.term_service_installed ? "1" : "0");
    emit_kv("term_service_running", status.term_service_running ? "1" : "0");
    emit_kv("term_service_state", static_cast<long long>(status.term_service_state));
    emit_kv("term_service_start_type", static_cast<long long>(status.term_service_start_type));
    emit_kv("rdp_host_enabled", status.rdp_host_enabled ? "1" : "0");
    emit_kv("rdp_policy_present", status.rdp_policy_present ? "1" : "0");
    emit_kv("rdp_policy_deny", status.rdp_policy_deny ? "1" : "0");
    emit_kv("rdp_port", static_cast<long long>(status.rdp_port));
    emit_kv("service_dll", status.service_dll);
    emit_kv("service_dll_type_ok", status.service_dll_type_ok ? "1" : "0");
    emit_kv("service_dll_hijacked", status.service_dll_hijacked ? "1" : "0");
    emit_kv("native_service_dll", status.native_service_dll);
  }

  int
  cmd_status() {
    print_environment(collect_environment());
    return 0;
  }

  int
  cmd_enable() {
    if (!api_available()) {
      emit("error=WTSEnableChildSessions is not available on this Windows build");
      return 1;
    }
    bool already_enabled = false;
    DWORD error = ERROR_SUCCESS;
    if (!enable_child_sessions(already_enabled, error)) {
      emit("child_sessions_enabled=0");
      emit_kv("error_win32", static_cast<long long>(error));
      emit("error=enable child sessions failed; run elevated (administrator)");
      return 1;
    }
    emit("child_sessions_enabled=1");
    emit_kv("already_enabled", already_enabled ? "1" : "0");
    return 0;
  }

  int
  cmd_prepare(const std::vector<std::wstring> &args) {
    bool enable_rdp = false;
    for (const auto &arg : args) {
      if (arg == L"--enable-rdp") {
        enable_rdp = true;
      }
      else {
        emit("error=unknown prepare option: " + to_utf8(arg));
        return 1;
      }
    }

    bool ok = true;
    if (!api_available()) {
      emit("api_available=0");
      emit("error=WTSEnableChildSessions is not available on this Windows build");
      return 1;
    }

    bool already_enabled = false;
    DWORD error = ERROR_SUCCESS;
    if (!enable_child_sessions(already_enabled, error)) {
      emit("child_sessions_enabled=0");
      emit_kv("enable_error_win32", static_cast<long long>(error));
      emit("error=enabling child sessions failed; run as administrator");
      ok = false;
    }
    else {
      emit("child_sessions_enabled=1");
    }

    environment_status_t status = collect_environment();
    if (status.term_service_installed && !status.term_service_running) {
      DWORD start_error = ERROR_SUCCESS;
      if (start_term_service(start_error)) {
        emit("term_service_started=1");
      }
      else {
        emit("term_service_started=0");
        emit_kv("term_service_error_win32", static_cast<long long>(start_error));
        ok = false;
      }
      status = collect_environment();
    }
    else if (!status.term_service_installed) {
      emit("term_service_installed=0");
      ok = false;
    }

    if (!status.rdp_host_enabled) {
      if (status.rdp_policy_present && status.rdp_policy_deny) {
        emit("rdp_host_policy_deny=1");
        emit("warning=RDP host is denied by policy; local fDenyTSConnections cannot override it");
        ok = false;
      }
      else if (enable_rdp) {
        DWORD set_error = ERROR_SUCCESS;
        if (set_rdp_host_enabled(true, set_error)) {
          emit("rdp_host_enabled=1");
        }
        else {
          emit("rdp_host_enabled=0");
          emit_kv("rdp_enable_error_win32", static_cast<long long>(set_error));
          ok = false;
        }
      }
      else {
        emit("rdp_host_enabled=0");
        emit("warning=RDP host is disabled (fDenyTSConnections=1); rerun with --enable-rdp");
        ok = false;
      }
      status = collect_environment();
    }

    if (status.service_dll_hijacked) {
      emit("service_dll_hijacked=1");
      emit("warning=TermService ServiceDll does not point to the native termsrv.dll (RDP Wrapper/SuperRDP?); child sessions will fail");
      ok = false;
    }

    print_environment(collect_environment());
    return ok ? 0 : 2;
  }

  std::wstring
  read_password_line() {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (input != INVALID_HANDLE_VALUE && input != nullptr && GetConsoleMode(input, &mode)) {
      SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT);
      std::wstring password;
      for (;;) {
        wchar_t ch = 0;
        DWORD read = 0;
        if (!ReadConsoleW(input, &ch, 1, &read, nullptr) || read == 0) {
          break;
        }
        if (ch == L'\r') {
          continue;
        }
        if (ch == L'\n') {
          break;
        }
        if (ch == L'\b') {
          if (!password.empty()) {
            password.pop_back();
          }
          continue;
        }
        if (ch == 0x1A) {  // Ctrl+Z
          break;
        }
        password.push_back(ch);
      }
      SetConsoleMode(input, mode);
      std::fputc('\n', stdout);
      std::fflush(stdout);
      return password;
    }
    std::string line;
    if (!std::getline(std::cin, line)) {
      return {};
    }
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
      line.pop_back();
    }
    return utf8_to_wide(line);
  }

  int
  cmd_credential(const std::vector<std::wstring> &args) {
    if (args.empty()) {
      emit("error=credential requires status, save <user> or clear");
      return 1;
    }
    const std::wstring &action = args[0];
    std::wstring target { default_credential_target };
    for (size_t i = 1; i < args.size(); ++i) {
      if (args[i] == L"--target" && i + 1 < args.size()) {
        target = args[++i];
      }
    }

    if (action == L"status") {
      credential_t credential;
      DWORD error = ERROR_SUCCESS;
      if (read_credential(target, credential, error)) {
        emit("credential_saved=1");
        emit_kv("credential_user", credential.username);
        return 0;
      }
      emit("credential_saved=0");
      if (error != ERROR_NOT_FOUND) {
        emit_kv("error_win32", static_cast<long long>(error));
        return 1;
      }
      return 0;
    }

    if (action == L"save") {
      std::wstring username;
      for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == L"--target" && i + 1 < args.size()) {
          ++i;
          continue;
        }
        username = args[i];
        break;
      }
      if (username.empty()) {
        emit("error=credential save requires a username");
        return 1;
      }
      const std::wstring password = read_password_line();
      if (password.empty()) {
        emit("error=password must be provided on stdin");
        return 1;
      }
      credential_t credential;
      credential.username = username;
      credential.password = password;
      DWORD error = ERROR_SUCCESS;
      if (!save_credential(target, credential, error)) {
        emit("credential_saved=0");
        emit_kv("error_win32", static_cast<long long>(error));
        return 1;
      }
      emit("credential_saved=1");
      emit_kv("credential_user", username);
      return 0;
    }

    if (action == L"clear") {
      DWORD error = ERROR_SUCCESS;
      if (!delete_credential(target, error)) {
        if (error == ERROR_NOT_FOUND) {
          emit("credential_saved=0");
          return 0;
        }
        emit("credential_saved=0");
        emit_kv("error_win32", static_cast<long long>(error));
        return 1;
      }
      emit("credential_saved=0");
      return 0;
    }

    emit("error=unknown credential action: " + to_utf8(action));
    return 1;
  }

  int
  cmd_logoff(const std::vector<std::wstring> &args) {
    if (args.empty()) {
      emit("error=logoff requires a session id");
      return 1;
    }
    std::uint32_t session_id = invalid_session_id;
    if (!parse_u32(args[0], session_id) || session_id == invalid_session_id) {
      emit("error=invalid session id");
      return 1;
    }
    bool wait = false;
    for (size_t i = 1; i < args.size(); ++i) {
      if (args[i] == L"--wait") {
        wait = true;
      }
    }
    DWORD error = ERROR_SUCCESS;
    if (!logoff_session(session_id, wait, error)) {
      emit("logoff_ok=0");
      emit_kv("error_win32", static_cast<long long>(error));
      return 1;
    }
    emit("logoff_ok=1");
    return 0;
  }

  int
  cmd_launch(const std::vector<std::wstring> &args) {
    bool highest = true;
    std::wstring working_directory;
    size_t index = 0;
    while (index < args.size()) {
      if (args[index] == L"--limited") {
        highest = false;
        ++index;
      }
      else if (args[index] == L"--workdir" && index + 1 < args.size()) {
        working_directory = args[index + 1];
        index += 2;
      }
      else {
        break;
      }
    }
    if (index + 2 > args.size()) {
      emit("error=launch requires <session-id> <executable> [args...]");
      return 1;
    }
    std::uint32_t session_id = invalid_session_id;
    if (!parse_u32(args[index], session_id) || session_id == invalid_session_id) {
      emit("error=invalid session id");
      return 1;
    }
    ++index;
    const std::wstring &executable = args[index++];
    std::wstring command_arguments;
    for (; index < args.size(); ++index) {
      if (!command_arguments.empty()) {
        command_arguments.push_back(L' ');
      }
      command_arguments += quote_argument(args[index]);
    }
    const launch_result_t result = launch_in_session(session_id, executable, command_arguments,
      working_directory, highest);
    if (!result.ok) {
      emit("launch_ok=0");
      emit_kv("error_win32", static_cast<long long>(result.error));
      wchar_t hr_text[32] = {};
      swprintf_s(hr_text, L"0x%08X", static_cast<unsigned long>(result.hresult));
      emit_kv("error_hresult", hr_text);
      emit_kv("message", result.message);
      return 1;
    }
    emit("launch_ok=1");
    emit_kv("message", result.message);
    return 0;
  }

  bool
  is_terminal_logon_error(int code) {
    return !(code == -5 || code == -4 || code == -2 || code == 3);
  }

  bool
  is_credential_rejected(int disconnect_reason, int logon_error_code) {
    return disconnect_reason == 0x807 || disconnect_reason == 0xA07 ||
           logon_error_code == 0 || logon_error_code == static_cast<int>(0xC000006D);
  }

  int
  cmd_host(const std::vector<std::wstring> &args) {
    rdp_host_options_t options;
    int timeout_seconds = 60;
    int max_retries = 5;
    bool keep_session = false;
    bool use_credential = true;

    for (size_t i = 0; i < args.size(); ++i) {
      const std::wstring &arg = args[i];
      if (arg == L"--width" && i + 1 < args.size()) {
        if (!parse_int(args[++i], options.width) || options.width < 200 || options.width > 8192) {
          emit("error=invalid --width");
          return 1;
        }
      }
      else if (arg == L"--height" && i + 1 < args.size()) {
        if (!parse_int(args[++i], options.height) || options.height < 200 || options.height > 8192) {
          emit("error=invalid --height");
          return 1;
        }
      }
      else if (arg == L"--target" && i + 1 < args.size()) {
        options.credential_target = args[++i];
      }
      else if (arg == L"--timeout" && i + 1 < args.size()) {
        if (!parse_int(args[++i], timeout_seconds) || timeout_seconds < 5 || timeout_seconds > 600) {
          emit("error=invalid --timeout");
          return 1;
        }
      }
      else if (arg == L"--max-retries" && i + 1 < args.size()) {
        if (!parse_int(args[++i], max_retries) || max_retries < 0 || max_retries > 100) {
          emit("error=invalid --max-retries");
          return 1;
        }
      }
      else if (arg == L"--visible") {
        options.window_visible = true;
      }
      else if (arg == L"--keep-session") {
        keep_session = true;
      }
      else if (arg == L"--audio-redirect") {
        options.disable_remote_audio = false;
      }
      else if (arg == L"--no-smart-sizing") {
        options.smart_sizing = false;
      }
      else if (arg == L"--no-system-shortcuts") {
        options.send_system_shortcuts = false;
      }
      else if (arg == L"--no-credential") {
        use_credential = false;
      }
      else {
        emit("error=unknown host option: " + to_utf8(arg));
        return 1;
      }
    }

    setvbuf(stdout, nullptr, _IONBF, 0);
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    if (!api_available()) {
      emit("event=error");
      emit("message=WTSEnableChildSessions is not available on this Windows build");
      return 1;
    }

    bool enabled = false;
    DWORD error = ERROR_SUCCESS;
    if (!is_child_sessions_enabled(enabled, error) || !enabled) {
      bool already_enabled = false;
      if (!enable_child_sessions(already_enabled, error)) {
        emit("event=error");
        emit("message=could not enable child sessions; run prepare as administrator");
        emit_kv("error_win32", static_cast<long long>(error));
        return 1;
      }
    }
    emit("child_sessions_enabled=1");

    bool credential_loaded = false;
    if (use_credential) {
      credential_t credential;
      if (read_credential(options.credential_target, credential, error)) {
        options.username = credential.username;
        options.password = credential.password;
        options.has_credential = true;
        credential_loaded = true;
        emit("credential_loaded=1");
      }
      else {
        emit("credential_loaded=0");
        if (error != ERROR_NOT_FOUND) {
          emit_kv("credential_error_win32", static_cast<long long>(error));
        }
      }
    }

    rdp_host_callbacks_t callbacks;
    callbacks.on_connecting = []() {
      emit("event=connecting");
    };
    callbacks.on_connected = []() {
      emit("event=connected");
    };
    callbacks.on_login_complete = []() {
      emit("event=login_complete");
    };
    // Disconnect and fatal events are emitted by the main loop with the
    // extended reason and error description; the sink only records the flags.
    callbacks.on_disconnected = [](int, int) {};
    callbacks.on_fatal_error = [](int) {};
    callbacks.on_logon_error = [](int code) {
      emit("event=logon_error code=" + std::to_string(code));
    };
    callbacks.on_log = [](const std::wstring &message) {
      emit("log=" + to_utf8(message));
    };

    rdp_activex_host_t host;
    std::wstring create_error;
    if (!host.create(options, callbacks, create_error)) {
      emit("event=error");
      emit_kv("message", create_error);
      return 1;
    }

    enum class state_e {
      idle,
      connecting,
      connected,
      waiting_retry,
      stopping,
    };
    state_e state = state_e::idle;
    int attempt = 0;
    ULONGLONG deadline_ms = 0;
    ULONGLONG retry_at_ms = 0;
    ULONGLONG last_input_disable_ms = 0;
    std::uint32_t child_session_id = invalid_session_id;
    bool credential_rejected = false;
    int exit_code = 0;

    const auto connect_started = [&](int next_attempt) {
      attempt = next_attempt;
      host.clear_event_flags();
      std::wstring connect_error;
      if (!host.connect(connect_error)) {
        emit("event=connect_error");
        emit_kv("message", connect_error);
        if (attempt > max_retries) {
          emit("event=give_up attempts=" + std::to_string(attempt - 1));
          exit_code = 2;
          state = state_e::stopping;
          return;
        }
        const int delay_seconds = std::min(1 << std::min(attempt - 1, 5), 30);
        emit("event=retry_in seconds=" + std::to_string(delay_seconds));
        retry_at_ms = GetTickCount64() + static_cast<ULONGLONG>(delay_seconds) * 1000;
        state = state_e::waiting_retry;
        return;
      }
      emit("event=connect_started attempt=" + std::to_string(attempt));
      deadline_ms = GetTickCount64() + static_cast<ULONGLONG>(timeout_seconds) * 1000;
      state = state_e::connecting;
    };

    const auto stop_cleanup = [&]() {
      if (state == state_e::connecting || state == state_e::connected) {
        host.disconnect();
        const ULONGLONG wait_until = GetTickCount64() + 2000;
        while (GetTickCount64() < wait_until && !host.disconnected()) {
          host.wait_and_pump(20);
        }
      }
      if (child_session_id != invalid_session_id && !keep_session) {
        DWORD logoff_error = ERROR_SUCCESS;
        if (logoff_session(child_session_id, false, logoff_error)) {
          emit("event=child_session_logoff session=" + std::to_string(child_session_id));
        }
        else {
          emit("event=child_session_logoff_failed session=" + std::to_string(child_session_id) +
               " error=" + std::to_string(logoff_error));
        }
      }
      host.destroy();
    };

    while (!g_stop_requested.load() && !host.close_requested() && state != state_e::stopping) {
      host.wait_and_pump(20);
      const ULONGLONG now = GetTickCount64();

      if (state == state_e::idle) {
        connect_started(1);
        continue;
      }

      if (state == state_e::waiting_retry) {
        if (now >= retry_at_ms) {
          connect_started(attempt + 1);
        }
        continue;
      }

      if (state == state_e::connecting) {
        if (host.login_complete()) {
          child_session_id = invalid_session_id;
          DWORD query_error = ERROR_SUCCESS;
          for (int poll = 0; poll < 100; ++poll) {
            if (get_child_session_id(child_session_id, query_error) && child_session_id != invalid_session_id) {
              break;
            }
            host.wait_and_pump(50);
          }
          if (child_session_id == invalid_session_id) {
            emit("event=error");
            emit("message=RDP login completed but WTSGetChildSessionId returned no child session");
            host.disconnect();
            host.wait_and_pump(500);
            ++attempt;
            if (attempt > max_retries) {
              exit_code = 2;
              break;
            }
            const int delay_seconds = std::min(1 << std::min(attempt - 1, 5), 30);
            emit("event=retry_in seconds=" + std::to_string(delay_seconds));
            retry_at_ms = now + static_cast<ULONGLONG>(delay_seconds) * 1000;
            state = state_e::waiting_retry;
            continue;
          }
          attempt = 0;
          emit("child_session_id=" + std::to_string(child_session_id));
          host.disable_input_window();
          last_input_disable_ms = now;
          state = state_e::connected;
          continue;
        }

        bool failed = false;
        int failure_reason = 0;
        int failure_extended = 0;
        int failure_logon_code = -1000;
        bool failure_fatal = false;

        if (host.disconnected()) {
          failed = true;
          failure_reason = host.disconnect_reason();
          failure_extended = host.extended_disconnect_reason();
          const std::wstring description = host.error_description(failure_reason, failure_extended);
          emit("event=disconnected reason=" + std::to_string(failure_reason) +
               " extended=" + std::to_string(failure_extended));
          if (!description.empty()) {
            emit_kv("description", description);
          }
        }
        if (host.fatal_error()) {
          failed = true;
          failure_fatal = true;
          emit("event=fatal_error code=" + std::to_string(host.fatal_error_code()));
        }
        if (host.logon_error() && is_terminal_logon_error(host.logon_error_code())) {
          failed = true;
          failure_logon_code = host.logon_error_code();
        }
        if (!failed && now >= deadline_ms) {
          failed = true;
          emit("event=connect_timeout timeout_s=" + std::to_string(timeout_seconds));
        }

        if (failed) {
          if (credential_loaded &&
              is_credential_rejected(failure_reason, failure_logon_code)) {
            credential_rejected = true;
            emit("event=credential_rejected");
            emit("message=saved credential was rejected; update or clear it with the credential command");
            exit_code = 3;
            break;
          }
          host.disconnect();
          const ULONGLONG wait_until = now + 2000;
          while (GetTickCount64() < wait_until && !host.disconnected()) {
            host.wait_and_pump(20);
          }
          if (failure_fatal || failure_logon_code != -1000) {
            emit("event=connect_failed");
          }
          ++attempt;
          if (attempt > max_retries) {
            emit("event=give_up attempts=" + std::to_string(attempt - 1));
            exit_code = 2;
            break;
          }
          const int delay_seconds = std::min(1 << std::min(attempt - 1, 5), 30);
          emit("event=retry_in seconds=" + std::to_string(delay_seconds));
          retry_at_ms = now + static_cast<ULONGLONG>(delay_seconds) * 1000;
          state = state_e::waiting_retry;
        }
        continue;
      }

      if (state == state_e::connected) {
        if (host.disconnected() || host.fatal_error()) {
          int reason = 0;
          int extended = 0;
          if (host.disconnected()) {
            reason = host.disconnect_reason();
            extended = host.extended_disconnect_reason();
            const std::wstring description = host.error_description(reason, extended);
            emit("event=disconnected reason=" + std::to_string(reason) +
                 " extended=" + std::to_string(extended));
            if (!description.empty()) {
              emit_kv("description", description);
            }
          }
          if (host.fatal_error()) {
            emit("event=fatal_error code=" + std::to_string(host.fatal_error_code()));
          }
          if (child_session_id != invalid_session_id) {
            emit("event=child_session_lost session=" + std::to_string(child_session_id));
          }
          child_session_id = invalid_session_id;
          host.disconnect();
          const ULONGLONG wait_until = now + 2000;
          while (GetTickCount64() < wait_until && !host.disconnected()) {
            host.wait_and_pump(20);
          }
          attempt = 1;
          const int delay_seconds = 1;
          emit("event=retry_in seconds=" + std::to_string(delay_seconds));
          retry_at_ms = now + static_cast<ULONGLONG>(delay_seconds) * 1000;
          state = state_e::waiting_retry;
          continue;
        }
        if (now - last_input_disable_ms >= 1000) {
          host.disable_input_window();
          last_input_disable_ms = now;
        }
      }
    }

    if (!credential_rejected) {
      emit("event=stopping");
    }
    stop_cleanup();
    emit("event=stopped");
    return exit_code;
  }

  void
  print_help() {
    emit("usage: sunshine-session-host <command> [options]");
    emit("  status");
    emit("  enable");
    emit("  prepare [--enable-rdp]");
    emit("  credential status|save <user>|clear [--target <name>]");
    emit("  host [--width N] [--height N] [--target <name>] [--visible] [--keep-session]");
    emit("       [--audio-redirect] [--no-smart-sizing] [--no-system-shortcuts]");
    emit("       [--timeout seconds] [--max-retries N] [--no-credential]");
    emit("  launch [--limited] [--workdir <dir>] <session-id> <executable> [args...]");
    emit("  logoff <session-id> [--wait]");
  }
}  // namespace

int
main() {
  int argc = 0;
  LPWSTR *argv_raw = CommandLineToArgvW(GetCommandLineW(), &argc);
  if (!argv_raw) {
    return 1;
  }
  std::vector<std::wstring> args;
  args.reserve(argc > 0 ? static_cast<size_t>(argc - 1) : 0);
  for (int i = 1; i < argc; ++i) {
    args.emplace_back(argv_raw[i]);
  }
  LocalFree(argv_raw);

  if (args.empty() || args[0] == L"--help" || args[0] == L"-h" || args[0] == L"help") {
    print_help();
    return args.empty() ? 1 : 0;
  }

  const std::wstring command = args[0];
  std::vector<std::wstring> rest(args.begin() + 1, args.end());
  if (command == L"status") {
    return cmd_status();
  }
  if (command == L"enable") {
    return cmd_enable();
  }
  if (command == L"prepare") {
    return cmd_prepare(rest);
  }
  if (command == L"credential") {
    return cmd_credential(rest);
  }
  if (command == L"host") {
    return cmd_host(rest);
  }
  if (command == L"launch") {
    return cmd_launch(rest);
  }
  if (command == L"logoff") {
    return cmd_logoff(rest);
  }

  emit("error=unknown command: " + to_utf8(command));
  print_help();
  return 1;
}
