// Standalone Windows x64 diagnostic. Build with the Windows 11 SDK:
// cl /EHsc /std:c++17 /MT /W4 server_silo_probe.cpp
// --hcs adds a read-only HCS capabilities query. No compute systems are created.
// Optional --log writes a new GUID-named UTF-8 text file beside this executable.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <computecore.h>
#include <cstdio>
#include <string>
#include <io.h>
#include <fcntl.h>

#pragma comment(lib, "ole32")
#pragma comment(lib, "computecore")
#pragma comment(lib, "advapi32")

namespace {
  using std::wstring;

  struct handle {
    HANDLE h;
    ~handle() { if (h) CloseHandle(h); }
  };

  wstring unique_id() {
    GUID id {};
    wchar_t text[40] {};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, text, 40)) return {};
    return wstring(text + 1, 36);
  }

  // The SDK labels 38 and 40 as reserved. The names and x64 layout below
  // are from phnt/ntpsapi.h, not a stable Windows contract.
  constexpr auto server_info = JobObjectReserved16Information;
  constexpr auto server_init = JobObjectReserved18Information;
  static_assert(server_info == 38 && server_init == 40);
  struct init_information {
    HANDLE delete_event;
    BOOLEAN downlevel;
  };
  static_assert(sizeof(init_information) == 16);

  bool inspect(HANDLE job, const wchar_t *stage) {
    SILOOBJECT_BASIC_INFORMATION info {};
    if (!QueryInformationJobObject(job, JobObjectSiloBasicInformation, &info, sizeof info, nullptr)) {
      wprintf(L"%ls silo_query_error=%lu\n", stage, GetLastError());
      return false;
    }
    wprintf(L"%ls silo=%lu processes=%lu IsInServerSilo=%u", stage, info.SiloId,
            info.NumberOfProcesses, info.IsInServerSilo);
    SERVERSILO_BASIC_INFORMATION server {};
    if (QueryInformationJobObject(job, server_info, &server, sizeof server, nullptr)) {
      wprintf(L" service_session=%lu state=%d\n", server.ServiceSessionId, server.State);
    } else {
      wprintf(L" server_query_error=%lu\n", GetLastError());
    }
    return true;
  }

  bool empty_job() {
    handle deleted {CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    handle job {CreateJobObjectW(nullptr, nullptr)};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit {};
    limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!deleted.h || !job.h ||
        !SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limit, sizeof limit) ||
        !SetInformationJobObject(job.h, JobObjectCreateSilo, nullptr, 0)) {
      wprintf(L"job_setup_error=%lu\n", GetLastError());
      return false;
    }
    if (!inspect(job.h, L"before")) return false;
    // Only our own empty job. No privilege changes or host namespace mappings.
    init_information request {deleted.h, FALSE};
    BOOL initialized = SetInformationJobObject(job.h, server_init, &request, sizeof request);
    DWORD error = initialized ? 0 : GetLastError();
    wprintf(L"initialize=%d win32=%lu\n", initialized, error);
    return inspect(job.h, L"after");
  }

  bool hcs_capabilities() {
    PWSTR info = nullptr;
    HRESULT hr = HcsGetServiceProperties(LR"({"PropertyTypes":["Basic"]})", &info);
    wprintf(L"hcs=0x%08lx\n", hr);
    if (info) {
      if (SUCCEEDED(hr)) wprintf(L"%ls\n", info);
      CoTaskMemFree(info);
    }
    return SUCCEEDED(hr);
  }
}

int wmain(int argc, wchar_t **argv) {
  bool hcs = false, log = false;
  for (int i = 1; i < argc; ++i) {
    if (!wcscmp(argv[i], L"--hcs")) hcs = true;
    else if (!wcscmp(argv[i], L"--log")) log = true;
    else return 2;
  }
  if (log) {
    wchar_t exe[MAX_PATH] {};
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    auto id = unique_id();
    if (!n || n >= MAX_PATH || id.empty()) return 3;
    auto file = wstring(exe) + L"." + id + L".txt";
    FILE *stream = nullptr;
    if (_wfreopen_s(&stream, file.c_str(), L"wx", stdout)) return 3;
    _setmode(_fileno(stdout), _O_U8TEXT);
    setvbuf(stdout, nullptr, _IONBF, 0);
  }
  TOKEN_ELEVATION elevation {};
  DWORD bytes = 0, session = MAXDWORD;
  ProcessIdToSessionId(GetCurrentProcessId(), &session);
  if (!GetTokenInformation(GetCurrentProcessToken(), TokenElevation, &elevation, sizeof elevation, &bytes)) return 4;
  wprintf(L"session=%lu elevated=%lu\n", session, elevation.TokenIsElevated);
  bool queried = empty_job();
  bool checked = !hcs || hcs_capabilities();
  wprintf(L"diagnostic_complete=%d\n", queried && checked);
  return queried && checked ? 0 : 1;
}
