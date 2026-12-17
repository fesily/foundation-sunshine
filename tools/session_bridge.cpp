/**
 * @file tools/session_bridge.cpp
 * @brief Parent-session bridge that owns the Child Session RDP host and switches
 *        the Sunshine core process between the console session and the child session.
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
#include <tlhelp32.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wtsapi32.h>
// clang-format on

#include "tools/child_session.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace child_session;
using json = nlohmann::json;

namespace {
  constexpr int kDefaultBridgePort = 47991;
  constexpr int kSwitchDelayMs = 500;

  std::atomic<bool> g_stop { false };
  std::atomic<bool> g_host_running { false };
  std::atomic<std::uint32_t> g_child_session_id { invalid_session_id };
  std::atomic<DWORD> g_host_pid { 0 };
  std::atomic<bool> g_switching { false };
  std::mutex g_log_mutex;
  std::wstring g_exe_dir;
  std::wstring g_core_exe;
  std::wstring g_host_exe;
  std::wstring g_gui_exe;
  std::wstring g_config_dir;
  std::wstring g_work_dir;
  std::wstring g_log_path;
  std::string g_token;
  int g_port = kDefaultBridgePort;
  HANDLE g_host_process = nullptr;
  HANDLE g_host_read = nullptr;
  std::thread g_host_reader;

  std::string
  now_text() {
    SYSTEMTIME st {};
    GetLocalTime(&st);
    char buf[64] = {};
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d.%03d",
      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
  }

  void
  log_line(const std::string &text) {
    std::lock_guard lock(g_log_mutex);
    std::string line = "[" + now_text() + "] " + text + "\n";
    OutputDebugStringA(line.c_str());
    if (!g_log_path.empty()) {
      std::ofstream out(g_log_path.c_str(), std::ios::app | std::ios::binary);
      out << line;
    }
  }

  std::wstring
  path_join(const std::wstring &a, const std::wstring &b) {
    if (a.empty()) return b;
    wchar_t last = a.back();
    if (last == L'\\' || last == L'/') return a + b;
    return a + L"\\" + b;
  }

  std::wstring
  module_dir() {
    std::wstring path(32768, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    path.resize(len);
    auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring {} : path.substr(0, slash);
  }

  std::string
  trim_ascii(std::string value) {
    while (!value.empty() && (value.back() == '\r' || value.back() == '\n' || value.back() == ' ' || value.back() == '\t')) value.pop_back();
    size_t start = 0;
    while (start < value.size() && (value[start] == '\r' || value[start] == '\n' || value[start] == ' ' || value[start] == '\t')) ++start;
    return value.substr(start);
  }

  std::string
  read_token_file() {
    std::ifstream in(path_join(g_config_dir, L"local-auth.token").c_str(), std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return trim_ascii(ss.str());
  }

  DWORD
  current_session_id() {
    DWORD sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    return sid;
  }

  bool
  session_is_rdp(DWORD session_id) {
    LPWSTR buffer = nullptr;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSClientProtocolType, &buffer, &bytes)) return false;
    bool rdp = false;
    if (buffer && bytes >= sizeof(WORD)) {
      rdp = *reinterpret_cast<WORD *>(buffer) == 2;
    }
    WTSFreeMemory(buffer);
    return rdp;
  }

  std::vector<DWORD>
  find_processes(const std::wstring &exe_name, bool match_full_path, DWORD session_filter = 0xFFFFFFFFu) {
    std::vector<DWORD> result;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return result;
    PROCESSENTRY32W pe {};
    pe.dwSize = sizeof(pe);
    std::wstring expected_name = exe_name;
    if (match_full_path) {
      auto slash = expected_name.find_last_of(L"\\/");
      if (slash != std::wstring::npos) expected_name = expected_name.substr(slash + 1);
    }
    if (Process32FirstW(snap, &pe)) {
      do {
        if (_wcsicmp(pe.szExeFile, expected_name.c_str()) != 0) continue;
        DWORD sid = 0;
        if (!ProcessIdToSessionId(pe.th32ProcessID, &sid)) continue;
        if (session_filter != 0xFFFFFFFFu && sid != session_filter) continue;
        if (match_full_path) {
          HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
          if (!proc) continue;
          wchar_t path[32768] = {};
          DWORD size = static_cast<DWORD>(std::size(path));
          bool ok = QueryFullProcessImageNameW(proc, 0, path, &size) != FALSE;
          CloseHandle(proc);
          if (!ok || _wcsicmp(path, exe_name.c_str()) != 0) continue;
        }
        result.push_back(pe.th32ProcessID);
      } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return result;
  }

  bool
  terminate_pid(DWORD pid, int wait_ms = 4000) {
    HANDLE proc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    if (!proc) {
      log_line("terminate: OpenProcess pid=" + std::to_string(pid) + " err=" + std::to_string(GetLastError()));
      return false;
    }
    BOOL ok = TerminateProcess(proc, 1);
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    WaitForSingleObject(proc, wait_ms);
    CloseHandle(proc);
    if (!ok && err != ERROR_ACCESS_DENIED) {
      log_line("terminate: TerminateProcess pid=" + std::to_string(pid) + " err=" + std::to_string(err));
    }
    return ok != FALSE;
  }

  int
  terminate_matching(const std::wstring &exe, bool full_path, DWORD session_filter = 0xFFFFFFFFu) {
    int count = 0;
    for (DWORD pid : find_processes(exe, full_path, session_filter)) {
      if (pid == GetCurrentProcessId()) continue;
      if (terminate_pid(pid)) ++count;
    }
    return count;
  }

  void
  read_host_output() {
    std::string pending;
    char buf[4096];
    DWORD read = 0;
    while (!g_stop.load() && g_host_read && ReadFile(g_host_read, buf, sizeof(buf), &read, nullptr) && read > 0) {
      pending.append(buf, buf + read);
      size_t pos;
      while ((pos = pending.find('\n')) != std::string::npos) {
        std::string line = trim_ascii(pending.substr(0, pos));
        pending.erase(0, pos + 1);
        if (line.empty()) continue;
        log_line("host: " + line);
        const std::string key = "child_session_id=";
        if (line.rfind(key, 0) == 0) {
          try {
            unsigned long value = std::stoul(line.substr(key.size()));
            g_child_session_id = static_cast<std::uint32_t>(value);
          } catch (...) {
          }
        }
      }
    }
  }

  bool
  start_host() {
    if (g_host_process) {
      DWORD exit_code = 0;
      if (WaitForSingleObject(g_host_process, 0) == WAIT_TIMEOUT) {
        return true;
      }
      CloseHandle(g_host_process);
      g_host_process = nullptr;
      g_host_running = false;
      g_child_session_id = invalid_session_id;
      g_host_pid = 0;
    }
    if (g_host_read) {
      CloseHandle(g_host_read);
      g_host_read = nullptr;
    }
    if (g_host_reader.joinable()) g_host_reader.join();

    SECURITY_ATTRIBUTES sa { sizeof(sa), nullptr, TRUE };
    HANDLE read_pipe = nullptr, write_pipe = nullptr;
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
      log_line("host: CreatePipe failed err=" + std::to_string(GetLastError()));
      return false;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = write_pipe;
    si.hStdError = write_pipe;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi {};
    std::wstring cmd = L"\"" + g_host_exe + L"\" host";
    std::wstring workdir = g_work_dir;
    BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, workdir.c_str(), &si, &pi);
    CloseHandle(write_pipe);
    if (!ok) {
      DWORD err = GetLastError();
      CloseHandle(read_pipe);
      log_line("host: CreateProcess failed err=" + std::to_string(err) + " exe=" + to_utf8(g_host_exe));
      return false;
    }
    CloseHandle(pi.hThread);
    g_host_process = pi.hProcess;
    g_host_pid = pi.dwProcessId;
    g_host_read = read_pipe;
    g_host_running = true;
    g_child_session_id = invalid_session_id;
    g_host_reader = std::thread(read_host_output);
    log_line("host: started pid=" + std::to_string(pi.dwProcessId));
    return true;
  }

  bool
  ensure_child_session(std::uint32_t &child_id, std::string &error) {
    child_id = g_child_session_id.load();
    if (child_id != invalid_session_id) {
      bool active = false;
      DWORD err = ERROR_SUCCESS;
      if (query_session_active(child_id, active, err) && active) {
        if (g_host_process && WaitForSingleObject(g_host_process, 0) == WAIT_TIMEOUT) return true;
      }
      child_id = invalid_session_id;
      g_child_session_id = invalid_session_id;
    }
    if (!start_host()) {
      error = "failed to start session host";
      return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (std::chrono::steady_clock::now() < deadline && !g_stop.load()) {
      child_id = g_child_session_id.load();
      if (child_id != invalid_session_id) {
        bool active = false;
        DWORD err = ERROR_SUCCESS;
        if (query_session_active(child_id, active, err) && active) {
          log_line("switch: child session ready id=" + std::to_string(child_id));
          return true;
        }
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    error = "timed out waiting for child session";
    return false;
  }

  bool
  start_core_in_parent(std::string &error) {
    std::wstring cmd = L"\"" + g_core_exe + L"\"";
    STARTUPINFOW si {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi {};
    if (!CreateProcessW(g_core_exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, g_work_dir.c_str(), &si, &pi)) {
      error = "CreateProcess failed err=" + std::to_string(GetLastError());
      return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
  }

  void
  switch_worker(const std::string &mode) {
    struct guard_t {
      ~guard_t() { g_switching = false; }
    } guard;
    std::this_thread::sleep_for(std::chrono::milliseconds(kSwitchDelayMs));
    log_line("switch: begin target=" + mode);
    if (mode == "child") {
      std::uint32_t child_id = invalid_session_id;
      std::string error;
      if (!ensure_child_session(child_id, error)) {
        log_line("switch: to child failed: " + error);
        return;
      }
      int killed = terminate_matching(g_core_exe, true);
      log_line("switch: killed core processes=" + std::to_string(killed));
      int killed_gui = terminate_matching(L"sunshine-gui.exe", false, child_id);
      if (killed_gui) log_line("switch: killed child-session GUI processes=" + std::to_string(killed_gui));
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      auto result = launch_in_session(child_id, g_core_exe, L"", g_work_dir, false);
      if (!result.ok) {
        log_line("switch: launch_in_session failed err=" + std::to_string(result.error) + " msg=" + to_utf8(result.message));
        return;
      }
      log_line("switch: core launched in child session=" + std::to_string(child_id));
      // A panel with autostart enabled in the child session can respawn a core there or
      // the parent panel can respawn a core in the parent session; keep only the child core.
      std::this_thread::sleep_for(std::chrono::seconds(2));
      for (int i = 0; i < 5; ++i) {
        auto pids = find_processes(g_core_exe, true);
        for (DWORD pid : pids) {
          DWORD sid = 0;
          if (ProcessIdToSessionId(pid, &sid) && sid != child_id) {
            log_line("switch: terminating stray parent-session core pid=" + std::to_string(pid));
            terminate_pid(pid);
          }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
      }
      log_line("switch: done target=child");
    }
    else if (mode == "parent") {
      DWORD parent_sid = current_session_id();
      int killed = terminate_matching(g_core_exe, true);
      log_line("switch: killed core processes=" + std::to_string(killed));
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      std::string error;
      if (!start_core_in_parent(error)) {
        log_line("switch: to parent failed: " + error);
        return;
      }
      log_line("switch: core launched in parent session=" + std::to_string(parent_sid));
      log_line("switch: done target=parent");
    }
  }

  bool
  header_matches(const std::string &value) {
    const std::string token = read_token_file();
    if (token.empty() || value.size() != token.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < value.size(); ++i) {
      diff |= static_cast<unsigned char>(value[i] ^ token[i]);
    }
    return diff == 0;
  }

  std::string
  lower_ascii(std::string s) {
    for (char &c : s) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
  }

  std::string
  status_json() {
    json body;
    body["ok"] = true;
    body["bridge_pid"] = static_cast<unsigned long>(GetCurrentProcessId());
    body["bridge_session_id"] = static_cast<unsigned long>(current_session_id());
    body["bridge_is_rdp"] = session_is_rdp(current_session_id());
    body["child_session_id"] = g_child_session_id.load() == invalid_session_id ? json(nullptr) : json(g_child_session_id.load());
    body["host_running"] = g_host_running.load();
    body["host_pid"] = g_host_pid.load();
    json cores = json::array();
    for (DWORD pid : find_processes(g_core_exe, true)) {
      DWORD sid = 0;
      ProcessIdToSessionId(pid, &sid);
      cores.push_back({ { "pid", pid }, { "session_id", sid } });
    }
    body["core_processes"] = cores;
    return body.dump();
  }

  void
  handle_client(SOCKET client) {
    std::string data;
    char buf[4096];
    while (data.find("\r\n\r\n") == std::string::npos) {
      int n = recv(client, buf, sizeof(buf), 0);
      if (n <= 0) {
        closesocket(client);
        return;
      }
      data.append(buf, buf + n);
      if (data.size() > 1024 * 1024) break;
    }
    auto head_end = data.find("\r\n\r\n");
    if (head_end == std::string::npos) {
      closesocket(client);
      return;
    }
    std::string head = data.substr(0, head_end);
    std::string body = data.substr(head_end + 4);
    std::istringstream hs(head);
    std::string request_line;
    std::getline(hs, request_line);
    if (!request_line.empty() && request_line.back() == '\r') request_line.pop_back();
    std::istringstream rl(request_line);
    std::string method, target;
    rl >> method >> target;
    size_t query = target.find('?');
    if (query != std::string::npos) target.resize(query);

    std::string line;
    std::string token_header;
    size_t content_length = 0;
    while (std::getline(hs, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      auto colon = line.find(':');
      if (colon == std::string::npos) continue;
      std::string name = lower_ascii(line.substr(0, colon));
      std::string value = line.substr(colon + 1);
      size_t start = 0;
      while (start < value.size() && (value[start] == ' ' || value[start] == '\t')) ++start;
      value = value.substr(start);
      if (name == "x-sunshine-local-token") token_header = value;
      if (name == "content-length") content_length = static_cast<size_t>(std::strtoull(value.c_str(), nullptr, 10));
    }
    while (body.size() < content_length) {
      int n = recv(client, buf, sizeof(buf), 0);
      if (n <= 0) break;
      body.append(buf, buf + n);
    }

    auto respond = [&](int status, const std::string &payload) {
      const char *reason = status == 200 ? "OK" : status == 400 ? "Bad Request" : status == 403 ? "Forbidden" : status == 404 ? "Not Found" : "Service Unavailable";
      std::ostringstream out;
      out << "HTTP/1.1 " << status << ' ' << reason << "\r\n"
          << "Content-Type: application/json\r\n"
          << "Content-Length: " << payload.size() << "\r\n"
          << "Connection: close\r\n\r\n"
          << payload;
      std::string text = out.str();
      send(client, text.data(), static_cast<int>(text.size()), 0);
    };

    if (!header_matches(token_header)) {
      respond(403, R"({"ok":false,"error":"forbidden"})");
      closesocket(client);
      return;
    }

    if (method == "GET" && target == "/status") {
      respond(200, status_json());
    }
    else if (method == "POST" && target == "/switch") {
      std::string mode;
      try {
        auto parsed = json::parse(body.empty() ? "{}" : body);
        mode = parsed.value("mode", "");
      } catch (...) {
      }
      if (mode != "child" && mode != "parent") {
        respond(400, R"({"ok":false,"error":"mode must be child or parent"})");
      }
      else if (g_switching.exchange(true)) {
        respond(409, R"({"ok":false,"error":"switch already in progress"})");
      }
      else {
        std::thread(switch_worker, mode).detach();
        json reply = { { "ok", true }, { "accepted", true }, { "target_mode", mode } };
        respond(200, reply.dump());
      }
    }
    else {
      respond(404, R"({"ok":false,"error":"not found"})");
    }
    closesocket(client);
  }

  int
  run_http_server() {
    WSADATA wsa {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
      WSACleanup();
      return 1;
    }
    BOOL reuse = TRUE;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuse), sizeof(reuse));
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(g_port));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == SOCKET_ERROR) {
      log_line("http: bind failed err=" + std::to_string(WSAGetLastError()));
      closesocket(listener);
      WSACleanup();
      return 1;
    }
    if (listen(listener, 16) == SOCKET_ERROR) {
      closesocket(listener);
      WSACleanup();
      return 1;
    }
    log_line("http: listening 127.0.0.1:" + std::to_string(g_port));
    while (!g_stop.load()) {
      SOCKET client = accept(listener, nullptr, nullptr);
      if (client == INVALID_SOCKET) {
        if (g_stop.load()) break;
        continue;
      }
      std::thread(handle_client, client).detach();
    }
    closesocket(listener);
    WSACleanup();
    return 0;
  }

  int
  install_autostart() {
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, nullptr, 0,
          KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
      return 1;
    }
    std::wstring exe(32768, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    exe.resize(len);
    std::wstring value = L"\"" + exe + L"\" bridge --core \"" + g_core_exe + L"\" --config-dir \"" + g_config_dir + L"\"";
    LONG result = RegSetValueExW(key, L"Sunshine Session Bridge", 0, REG_SZ,
      reinterpret_cast<const BYTE *>(value.c_str()), static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return result == ERROR_SUCCESS ? 0 : 1;
  }
}

int WINAPI
wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
  int argc = 0;
  LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  if (!argv) return 1;
  auto finish = [&](int code) {
    LocalFree(argv);
    return code;
  };

  g_exe_dir = module_dir();
  g_work_dir = g_exe_dir;
  g_core_exe = path_join(g_exe_dir, L"sunshine.exe");
  g_host_exe = path_join(g_exe_dir, L"sunshine-session-host.exe");
  g_gui_exe = path_join(path_join(g_exe_dir, L"assets"), L"gui\\sunshine-gui.exe");
  g_config_dir = path_join(g_exe_dir, L"config");

  bool force = false;
  bool autostart = false;
  bool bridge_mode = false;
  for (int i = 1; i < argc; ++i) {
    std::wstring arg = argv[i];
    if (arg == L"bridge") bridge_mode = true;
    else if (arg == L"install-autostart") autostart = true;
    else if (arg == L"--force") force = true;
    else if (arg == L"--core" && i + 1 < argc) g_core_exe = argv[++i];
    else if (arg == L"--host" && i + 1 < argc) g_host_exe = argv[++i];
    else if (arg == L"--config-dir" && i + 1 < argc) g_config_dir = argv[++i];
    else if (arg == L"--workdir" && i + 1 < argc) g_work_dir = argv[++i];
    else if (arg == L"--port" && i + 1 < argc) g_port = _wtoi(argv[++i]);
  }
  g_log_path = path_join(g_config_dir, L"session-bridge.log");
  if (autostart) return finish(install_autostart());
  if (!bridge_mode) {
    log_line("usage: sunshine-session-bridge bridge [--force] [--core <exe>] [--host <exe>] [--config-dir <dir>] [--workdir <dir>] [--port N]");
    return finish(1);
  }
  // HKCU Run is shared by every session of the user. Only the console session
  // (non-RDP) owns the bridge; an auto-start copy in a child session exits.
  if (!force && session_is_rdp(current_session_id())) {
    log_line("bridge: current session is RDP/child; exiting");
    return finish(0);
  }
  if (read_token_file().empty()) {
    log_line("bridge: warning: local-auth.token missing; requests will be rejected until it exists");
  }
  log_line("bridge: starting session=" + std::to_string(current_session_id()) + " core=" + to_utf8(g_core_exe) + " config=" + to_utf8(g_config_dir));
  const int result = run_http_server();
  return finish(result);
}
