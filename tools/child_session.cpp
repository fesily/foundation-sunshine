#include "tools/child_session.h"

#include <wincred.h>

#include <taskschd.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

namespace child_session {
  namespace {
    template <typename T>
    struct com_ptr {
      T *value = nullptr;
      ~com_ptr() {
        reset();
      }
      T **put() {
        reset();
        return &value;
      }
      T *get() const {
        return value;
      }
      T *operator->() const {
        return value;
      }
      void reset() {
        if (value) {
          value->Release();
          value = nullptr;
        }
      }
    };

    struct bstr_t {
      BSTR value = nullptr;
      explicit bstr_t(const wchar_t *text) {
        value = SysAllocString(text ? text : L"");
      }
      ~bstr_t() {
        if (value) {
          SysFreeString(value);
        }
      }
      bstr_t(const bstr_t &) = delete;
      bstr_t &operator=(const bstr_t &) = delete;
    };

    struct ole_init_guard {
      bool initialized = false;
      HRESULT hr = S_OK;
      ole_init_guard() {
        hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hr)) {
          initialized = true;
        }
      }
      ~ole_init_guard() {
        if (initialized) {
          CoUninitialize();
        }
      }
      bool ok() const {
        return initialized || hr == RPC_E_CHANGED_MODE;
      }
    };

    using wts_enable_child_sessions_fn = BOOL(WINAPI *)(BOOL);
    using wts_is_child_sessions_enabled_fn = BOOL(WINAPI *)(PBOOL);
    using wts_get_child_session_id_fn = BOOL(WINAPI *)(PULONG);

    HMODULE
    wts_module() {
      static HMODULE module = []() -> HMODULE {
        HMODULE handle = GetModuleHandleW(L"wtsapi32.dll");
        if (!handle) {
          handle = LoadLibraryW(L"wtsapi32.dll");
        }
        return handle;
      }();
      return module;
    }

    template <typename Fn>
    Fn
    wts_proc(const char *name) {
      const HMODULE module = wts_module();
      if (!module) {
        return nullptr;
      }
      return reinterpret_cast<Fn>(reinterpret_cast<void *>(GetProcAddress(module, name)));
    }

    bool
    read_registry_dword(HKEY root, const wchar_t *path, const wchar_t *name, DWORD &value, bool &found) {
      found = false;
      HKEY key = nullptr;
      if (RegOpenKeyExW(root, path, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
      }
      DWORD type = 0;
      DWORD size = sizeof(value);
      const auto result = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size);
      RegCloseKey(key);
      if (result != ERROR_SUCCESS || type != REG_DWORD || size != sizeof(value)) {
        return result == ERROR_SUCCESS;
      }
      found = true;
      return true;
    }

    bool
    read_registry_string(HKEY root, const wchar_t *path, const wchar_t *name, std::wstring &value, DWORD &type) {
      value.clear();
      type = REG_NONE;
      HKEY key = nullptr;
      if (RegOpenKeyExW(root, path, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
      }
      DWORD size = 0;
      DWORD queried_type = REG_NONE;
      auto result = RegQueryValueExW(key, name, nullptr, &queried_type, nullptr, &size);
      if (result != ERROR_SUCCESS) {
        RegCloseKey(key);
        return false;
      }
      std::vector<BYTE> buffer(size + sizeof(wchar_t), 0);
      result = RegQueryValueExW(key, name, nullptr, &queried_type, buffer.data(), &size);
      RegCloseKey(key);
      if (result != ERROR_SUCCESS) {
        return false;
      }
      type = queried_type;
      if (queried_type == REG_SZ || queried_type == REG_EXPAND_SZ) {
        const auto chars = size / sizeof(wchar_t);
        value.assign(reinterpret_cast<const wchar_t *>(buffer.data()), chars);
        while (!value.empty() && value.back() == L'\0') {
          value.pop_back();
        }
      }
      return true;
    }

    std::wstring
    expand_environment(const std::wstring &text) {
      if (text.empty()) {
        return text;
      }
      const DWORD needed = ExpandEnvironmentStringsW(text.c_str(), nullptr, 0);
      if (needed == 0) {
        return text;
      }
      std::wstring expanded(needed, L'\0');
      const DWORD written = ExpandEnvironmentStringsW(text.c_str(), expanded.data(), needed);
      if (written == 0 || written > needed) {
        return text;
      }
      expanded.resize(written > 0 ? written - 1 : 0);
      return expanded;
    }

    std::wstring
    system_termsrv_path() {
      wchar_t system_dir[MAX_PATH] = {};
      const UINT length = GetSystemDirectoryW(system_dir, MAX_PATH);
      if (length == 0 || length >= MAX_PATH) {
        return {};
      }
      return std::wstring(system_dir, length) + L"\\termsrv.dll";
    }

    std::wstring
    format_hresult(HRESULT hr) {
      wchar_t buffer[32] = {};
      swprintf_s(buffer, L"0x%08X", static_cast<unsigned long>(hr));
      return buffer;
    }

    launch_result_t
    fail_launch(HRESULT hr, DWORD error, const wchar_t *stage) {
      launch_result_t result;
      result.ok = false;
      result.hresult = hr;
      result.error = error;
      result.message = stage;
      if (hr != S_OK) {
        result.message += L": ";
        result.message += format_hresult(hr);
      }
      if (error != ERROR_SUCCESS) {
        result.message += L" (Win32 ";
        result.message += std::to_wstring(error);
        result.message += L")";
      }
      return result;
    }

    bool
    query_session_string(std::uint32_t session_id, WTS_INFO_CLASS info, std::wstring &value, DWORD &error) {
      value.clear();
      error = ERROR_SUCCESS;
      LPWSTR buffer = nullptr;
      DWORD bytes = 0;
      if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, info, &buffer, &bytes)) {
        error = GetLastError();
        return false;
      }
      if (buffer && bytes >= sizeof(wchar_t)) {
        value.assign(buffer);
      }
      if (buffer) {
        WTSFreeMemory(buffer);
      }
      return true;
    }
  }  // namespace

  bool
  api_available() {
    return wts_proc<wts_enable_child_sessions_fn>("WTSEnableChildSessions") != nullptr &&
           wts_proc<wts_is_child_sessions_enabled_fn>("WTSIsChildSessionsEnabled") != nullptr &&
           wts_proc<wts_get_child_session_id_fn>("WTSGetChildSessionId") != nullptr;
  }

  bool
  is_child_sessions_enabled(bool &enabled, DWORD &error) {
    enabled = false;
    error = ERROR_SUCCESS;
    const auto fn = wts_proc<wts_is_child_sessions_enabled_fn>("WTSIsChildSessionsEnabled");
    if (!fn) {
      error = ERROR_PROC_NOT_FOUND;
      return false;
    }
    BOOL value = FALSE;
    if (!fn(&value)) {
      error = GetLastError();
      return false;
    }
    enabled = value != FALSE;
    return true;
  }

  bool
  enable_child_sessions(bool &already_enabled, DWORD &error) {
    already_enabled = false;
    error = ERROR_SUCCESS;
    bool enabled = false;
    if (is_child_sessions_enabled(enabled, error)) {
      if (enabled) {
        already_enabled = true;
        return true;
      }
    }
    else if (error == ERROR_PROC_NOT_FOUND) {
      return false;
    }
    const auto fn = wts_proc<wts_enable_child_sessions_fn>("WTSEnableChildSessions");
    if (!fn) {
      error = ERROR_PROC_NOT_FOUND;
      return false;
    }
    if (!fn(TRUE)) {
      error = GetLastError();
      return false;
    }
    return true;
  }

  bool
  get_child_session_id(std::uint32_t &session_id, DWORD &error) {
    session_id = invalid_session_id;
    error = ERROR_SUCCESS;
    const auto fn = wts_proc<wts_get_child_session_id_fn>("WTSGetChildSessionId");
    if (!fn) {
      error = ERROR_PROC_NOT_FOUND;
      return false;
    }
    ULONG value = invalid_session_id;
    if (!fn(&value)) {
      error = GetLastError();
      if (error == ERROR_NOT_FOUND) {
        error = ERROR_SUCCESS;
        return true;
      }
      return false;
    }
    session_id = value == invalid_session_id ? invalid_session_id : static_cast<std::uint32_t>(value);
    return true;
  }

  bool
  is_process_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
      return false;
    }
    TOKEN_ELEVATION elevation = {};
    DWORD size = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) != FALSE;
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
  }

  bool
  is_running_as_system() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
      return false;
    }
    alignas(TOKEN_USER) BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE] = {};
    DWORD size = 0;
    const bool ok = GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size) != FALSE;
    CloseHandle(token);
    if (!ok) {
      return false;
    }
    return IsWellKnownSid(reinterpret_cast<TOKEN_USER *>(buffer)->User.Sid, WinLocalSystemSid) != FALSE;
  }

  std::uint16_t
  configured_rdp_port() {
    DWORD value = 0;
    bool found = false;
    if (read_registry_dword(HKEY_LOCAL_MACHINE,
          L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
          L"PortNumber", value, found) &&
        found && value > 0 && value <= 0xFFFF) {
      return static_cast<std::uint16_t>(value);
    }
    return 3389;
  }

  environment_status_t
  collect_environment() {
    environment_status_t status;
    status.api_available = api_available();

    DWORD error = ERROR_SUCCESS;
    if (status.api_available) {
      bool enabled = false;
      if (is_child_sessions_enabled(enabled, error)) {
        status.child_sessions_enabled = enabled;
      }
      std::uint32_t id = invalid_session_id;
      if (get_child_session_id(id, error) && id != invalid_session_id) {
        status.has_child_session_id = true;
        status.child_session_id = id;
      }
    }

    status.elevated = is_process_elevated();
    status.system = is_running_as_system();

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
      SC_HANDLE service = OpenServiceW(scm, L"TermService", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
      if (service) {
        status.term_service_installed = true;
        SERVICE_STATUS_PROCESS status_process = {};
        DWORD needed = 0;
        if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
              reinterpret_cast<LPBYTE>(&status_process), sizeof(status_process), &needed)) {
          status.term_service_state = status_process.dwCurrentState;
          status.term_service_running = status_process.dwCurrentState == SERVICE_RUNNING;
        }
        DWORD config_size = 0;
        QueryServiceConfigW(service, nullptr, 0, &config_size);
        if (config_size > 0) {
          std::vector<BYTE> buffer(config_size);
          if (QueryServiceConfigW(service, reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(buffer.data()), config_size, &config_size)) {
            const auto *config = reinterpret_cast<const QUERY_SERVICE_CONFIGW *>(buffer.data());
            status.term_service_start_type = config->dwStartType;
          }
        }
        CloseServiceHandle(service);
      }
      CloseServiceHandle(scm);
    }

    DWORD deny = 1;
    bool found = false;
    if (read_registry_dword(HKEY_LOCAL_MACHINE,
          L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", L"fDenyTSConnections", deny, found) &&
        found) {
      status.rdp_host_enabled = deny == 0;
    }

    DWORD policy_deny = 0;
    bool policy_found = false;
    if (read_registry_dword(HKEY_LOCAL_MACHINE,
          L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", L"fDenyTSConnections", policy_deny, policy_found) &&
        policy_found) {
      status.rdp_policy_present = true;
      status.rdp_policy_deny = policy_deny != 0;
    }

    status.rdp_port = configured_rdp_port();

    status.native_service_dll = system_termsrv_path();
    DWORD service_dll_type = REG_NONE;
    if (read_registry_string(HKEY_LOCAL_MACHINE,
          L"SYSTEM\\CurrentControlSet\\Services\\TermService\\Parameters", L"ServiceDll",
          status.service_dll, service_dll_type)) {
      status.service_dll_type_ok = service_dll_type == REG_EXPAND_SZ;
      const std::wstring expanded = expand_environment(status.service_dll);
      if (!expanded.empty() && !status.native_service_dll.empty()) {
        status.service_dll_hijacked = _wcsicmp(expanded.c_str(), status.native_service_dll.c_str()) != 0;
      }
    }

    return status;
  }

  bool
  start_term_service(DWORD &error) {
    error = ERROR_SUCCESS;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
      error = GetLastError();
      return false;
    }
    SC_HANDLE service = OpenServiceW(scm, L"TermService", SERVICE_START | SERVICE_QUERY_STATUS);
    if (!service) {
      error = GetLastError();
      CloseServiceHandle(scm);
      return false;
    }
    bool ok = true;
    if (!StartServiceW(service, 0, nullptr)) {
      const DWORD start_error = GetLastError();
      if (start_error != ERROR_SERVICE_ALREADY_RUNNING) {
        error = start_error;
        ok = false;
      }
    }
    if (ok) {
      const ULONGLONG deadline = GetTickCount64() + 15000;
      for (;;) {
        SERVICE_STATUS_PROCESS status = {};
        DWORD needed = 0;
        if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
              reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed)) {
          error = GetLastError();
          ok = false;
          break;
        }
        if (status.dwCurrentState == SERVICE_RUNNING) {
          break;
        }
        if (GetTickCount64() >= deadline) {
          error = ERROR_TIMEOUT;
          ok = false;
          break;
        }
        Sleep(100);
      }
    }
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return ok;
  }

  bool
  set_rdp_host_enabled(bool enabled, DWORD &error) {
    error = ERROR_SUCCESS;
    HKEY key = nullptr;
    const LSTATUS open_result = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", 0, KEY_SET_VALUE, &key);
    if (open_result != ERROR_SUCCESS) {
      error = static_cast<DWORD>(open_result);
      return false;
    }
    const DWORD value = enabled ? 0 : 1;
    const LSTATUS set_result = RegSetValueExW(key, L"fDenyTSConnections", 0, REG_DWORD,
      reinterpret_cast<const BYTE *>(&value), sizeof(value));
    RegCloseKey(key);
    if (set_result != ERROR_SUCCESS) {
      error = static_cast<DWORD>(set_result);
      return false;
    }
    return true;
  }

  bool
  logoff_session(std::uint32_t session_id, bool wait, DWORD &error) {
    error = ERROR_SUCCESS;
    if (!WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, session_id, wait ? TRUE : FALSE)) {
      error = GetLastError();
      return false;
    }
    return true;
  }

  bool
  read_credential(const std::wstring &target, credential_t &credential, DWORD &error) {
    credential = {};
    error = ERROR_SUCCESS;
    PCREDENTIALW raw = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &raw)) {
      error = GetLastError();
      return false;
    }
    if (raw->UserName) {
      credential.username = raw->UserName;
    }
    if (raw->CredentialBlob && raw->CredentialBlobSize >= sizeof(wchar_t)) {
      const size_t chars = raw->CredentialBlobSize / sizeof(wchar_t);
      credential.password.assign(reinterpret_cast<const wchar_t *>(raw->CredentialBlob), chars);
    }
    CredFree(raw);
    return true;
  }

  bool
  save_credential(const std::wstring &target, const credential_t &credential, DWORD &error) {
    error = ERROR_SUCCESS;
    std::vector<wchar_t> target_buffer(target.begin(), target.end());
    target_buffer.push_back(L'\0');
    std::vector<wchar_t> username_buffer(credential.username.begin(), credential.username.end());
    username_buffer.push_back(L'\0');
    const size_t password_bytes = credential.password.size() * sizeof(wchar_t);

    CREDENTIALW raw = {};
    raw.Type = CRED_TYPE_GENERIC;
    raw.TargetName = target_buffer.data();
    raw.Comment = const_cast<LPWSTR>(L"Sunshine child session RDP password");
    raw.CredentialBlobSize = static_cast<DWORD>(password_bytes);
    raw.CredentialBlob = password_bytes > 0
                           ? reinterpret_cast<LPBYTE>(const_cast<wchar_t *>(credential.password.data()))
                           : nullptr;
    raw.Persist = CRED_PERSIST_LOCAL_MACHINE;
    raw.UserName = username_buffer.data();
    if (!CredWriteW(&raw, 0)) {
      error = GetLastError();
      return false;
    }
    return true;
  }

  bool
  delete_credential(const std::wstring &target, DWORD &error) {
    error = ERROR_SUCCESS;
    if (!CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0)) {
      error = GetLastError();
      return false;
    }
    return true;
  }

  bool
  query_session_account(std::uint32_t session_id, std::wstring &account, DWORD &error) {
    account.clear();
    std::wstring user;
    std::wstring domain;
    if (!query_session_string(session_id, WTSUserName, user, error)) {
      return false;
    }
    if (!query_session_string(session_id, WTSDomainName, domain, error)) {
      return false;
    }
    if (user.empty()) {
      error = ERROR_NO_SUCH_USER;
      return false;
    }
    account = domain.empty() ? user : domain + L"\\" + user;
    return true;
  }

  bool
  query_session_active(std::uint32_t session_id, bool &active, DWORD &error) {
    active = false;
    error = ERROR_SUCCESS;
    LPWSTR buffer = nullptr;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSConnectState, &buffer, &bytes)) {
      error = GetLastError();
      return false;
    }
    if (buffer && bytes >= sizeof(WTS_CONNECTSTATE_CLASS)) {
      active = *reinterpret_cast<const WTS_CONNECTSTATE_CLASS *>(buffer) == WTSActive;
    }
    if (buffer) {
      WTSFreeMemory(buffer);
    }
    return true;
  }

  std::wstring
  quote_argument(const std::wstring &argument) {
    if (argument.empty()) {
      return L"\"\"";
    }
    if (argument.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
      return argument;
    }
    std::wstring quoted = L"\"";
    size_t backslashes = 0;
    for (const wchar_t ch : argument) {
      if (ch == L'\\') {
        ++backslashes;
      }
      else if (ch == L'"') {
        quoted.append(backslashes * 2 + 1, L'\\');
        quoted.push_back(L'"');
        backslashes = 0;
      }
      else {
        if (backslashes > 0) {
          quoted.append(backslashes, L'\\');
          backslashes = 0;
        }
        quoted.push_back(ch);
      }
    }
    if (backslashes > 0) {
      quoted.append(backslashes * 2, L'\\');
    }
    quoted.push_back(L'"');
    return quoted;
  }

  std::string
  to_utf8(const std::wstring &text) {
    if (text.empty()) {
      return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
      nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
      return {};
    }
    std::string result(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
      result.data(), needed, nullptr, nullptr);
    return result;
  }

  launch_result_t
  launch_in_session(std::uint32_t session_id, const std::wstring &executable,
    const std::wstring &arguments, const std::wstring &working_directory, bool highest) {
    if (session_id == invalid_session_id) {
      return fail_launch(S_OK, ERROR_INVALID_PARAMETER, L"invalid session id");
    }

    bool active = false;
    DWORD error = ERROR_SUCCESS;
    if (!query_session_active(session_id, active, error)) {
      return fail_launch(S_OK, error, L"query session state");
    }
    if (!active) {
      return fail_launch(S_OK, ERROR_NOT_READY, L"target session is not active");
    }

    std::wstring account;
    if (!query_session_account(session_id, account, error)) {
      return fail_launch(S_OK, error, L"query session account");
    }

    if (executable.empty()) {
      return fail_launch(S_OK, ERROR_INVALID_PARAMETER, L"executable path is empty");
    }
    std::vector<wchar_t> full_path(MAX_PATH);
    for (;;) {
      const DWORD length = GetFullPathNameW(executable.c_str(), static_cast<DWORD>(full_path.size()),
        full_path.data(), nullptr);
      if (length == 0) {
        return fail_launch(S_OK, GetLastError(), L"resolve executable path");
      }
      if (length < full_path.size()) {
        full_path.resize(length);
        break;
      }
      full_path.resize(length + 1);
    }
    std::wstring resolved_exe(full_path.begin(), full_path.end());
    const auto last_slash = resolved_exe.find_last_of(L"\\/");
    const auto dot = resolved_exe.find_last_of(L'.');
    if (dot == std::wstring::npos ||
        (last_slash != std::wstring::npos && dot < last_slash) ||
        _wcsicmp(resolved_exe.c_str() + dot, L".exe") != 0) {
      return fail_launch(S_OK, ERROR_BAD_EXE_FORMAT, L"only .exe targets are allowed");
    }
    const DWORD attributes = GetFileAttributesW(resolved_exe.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
      return fail_launch(S_OK, GetLastError(), L"executable does not exist");
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      return fail_launch(S_OK, ERROR_FILE_NOT_FOUND, L"executable is a directory");
    }

    std::wstring resolved_dir = working_directory;
    if (resolved_dir.empty()) {
      const auto slash = resolved_exe.find_last_of(L"\\/");
      if (slash != std::wstring::npos) {
        resolved_dir = resolved_exe.substr(0, slash);
      }
    }

    ole_init_guard ole;
    if (!ole.ok()) {
      return fail_launch(ole.hr, ERROR_SUCCESS, L"COM initialization failed");
    }

    com_ptr<ITaskService> service;
    HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
      IID_ITaskService, reinterpret_cast<void **>(service.put()));
    if (FAILED(hr)) {
      return fail_launch(hr, ERROR_SUCCESS, L"create Task Scheduler service");
    }

    VARIANT empty;
    VariantInit(&empty);
    hr = service->Connect(empty, empty, empty, empty);
    if (FAILED(hr)) {
      return fail_launch(hr, ERROR_SUCCESS, L"connect Task Scheduler service");
    }

    com_ptr<ITaskFolder> folder;
    bstr_t root_path(L"\\");
    hr = service->GetFolder(root_path.value, folder.put());
    if (FAILED(hr)) {
      return fail_launch(hr, ERROR_SUCCESS, L"open Task Scheduler root folder");
    }

    com_ptr<ITaskDefinition> definition;
    hr = service->NewTask(0, definition.put());
    if (FAILED(hr)) {
      return fail_launch(hr, ERROR_SUCCESS, L"create task definition");
    }

    {
      com_ptr<IRegistrationInfo> info;
      if (SUCCEEDED(definition->get_RegistrationInfo(info.put()))) {
        bstr_t author(L"Sunshine");
        info->put_Author(author.value);
        const std::wstring description = L"Temporary launch into Child Session " + std::to_wstring(session_id);
        bstr_t description_bstr(description.c_str());
        info->put_Description(description_bstr.value);
      }
    }

    {
      com_ptr<IPrincipal> principal;
      hr = definition->get_Principal(principal.put());
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"get task principal");
      }
      bstr_t account_bstr(account.c_str());
      hr = principal->put_UserId(account_bstr.value);
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"set task principal account");
      }
      hr = principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"set task logon type");
      }
      hr = principal->put_RunLevel(highest ? TASK_RUNLEVEL_HIGHEST : TASK_RUNLEVEL_LUA);
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"set task run level");
      }
    }

    {
      com_ptr<ITaskSettings> settings;
      hr = definition->get_Settings(settings.put());
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"get task settings");
      }
      settings->put_Enabled(VARIANT_TRUE);
      settings->put_Hidden(VARIANT_TRUE);
      settings->put_AllowDemandStart(VARIANT_TRUE);
      settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
      settings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
      bstr_t limit(L"PT0S");
      settings->put_ExecutionTimeLimit(limit.value);
    }

    {
      com_ptr<IActionCollection> actions;
      hr = definition->get_Actions(actions.put());
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"get task actions");
      }
      com_ptr<IAction> action;
      hr = actions->Create(TASK_ACTION_EXEC, action.put());
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"create task action");
      }
      com_ptr<IExecAction> exec;
      hr = action->QueryInterface(IID_IExecAction, reinterpret_cast<void **>(exec.put()));
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"query exec action");
      }
      bstr_t path_bstr(resolved_exe.c_str());
      bstr_t args_bstr(arguments.c_str());
      bstr_t dir_bstr(resolved_dir.c_str());
      hr = exec->put_Path(path_bstr.value);
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"set action path");
      }
      if (!arguments.empty()) {
        hr = exec->put_Arguments(args_bstr.value);
        if (FAILED(hr)) {
          return fail_launch(hr, ERROR_SUCCESS, L"set action arguments");
        }
      }
      if (!resolved_dir.empty()) {
        hr = exec->put_WorkingDirectory(dir_bstr.value);
        if (FAILED(hr)) {
          return fail_launch(hr, ERROR_SUCCESS, L"set action working directory");
        }
      }
    }

    GUID guid = {};
    CoCreateGuid(&guid);
    wchar_t guid_text[64] = {};
    StringFromGUID2(guid, guid_text, 64);
    std::wstring task_name = L"Sunshine-SessionHost-Launch-";
    for (const wchar_t ch : std::wstring(guid_text)) {
      if (ch != L'{' && ch != L'}') {
        task_name.push_back(ch);
      }
    }

    com_ptr<IRegisteredTask> registered;
    {
      bstr_t task_name_bstr(task_name.c_str());
      bstr_t user_bstr(account.c_str());
      VARIANT user_id;
      VariantInit(&user_id);
      user_id.vt = VT_BSTR;
      user_id.bstrVal = user_bstr.value;
      VARIANT password;
      VariantInit(&password);
      VARIANT sddl;
      VariantInit(&sddl);
      hr = folder->RegisterTaskDefinition(task_name_bstr.value, definition.get(), TASK_CREATE,
        user_id, password, TASK_LOGON_INTERACTIVE_TOKEN, sddl, registered.put());
      if (FAILED(hr)) {
        return fail_launch(hr, ERROR_SUCCESS, L"register temporary task");
      }
    }

    com_ptr<IRunningTask> running;
    VARIANT run_parameters;
    VariantInit(&run_parameters);
    hr = registered->RunEx(run_parameters, TASK_RUN_USE_SESSION_ID, static_cast<LONG>(session_id), nullptr, running.put());
    const HRESULT run_hr = hr;

    {
      bstr_t task_name_bstr(task_name.c_str());
      folder->DeleteTask(task_name_bstr.value, 0);
    }

    if (FAILED(run_hr)) {
      return fail_launch(run_hr, ERROR_SUCCESS, L"run temporary task in child session");
    }

    launch_result_t result;
    result.ok = true;
    result.error = ERROR_SUCCESS;
    result.hresult = S_OK;
    result.message = L"launched " + resolved_exe + L" in session " + std::to_wstring(session_id);
    return result;
  }
}  // namespace child_session
