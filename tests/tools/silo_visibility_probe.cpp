// x64 Native Tools: cl /std:c++17 /EHsc /MT /W4 silo_visibility_probe.cpp
// No inherited handles. Each observer examines only this run's GUID-named markers.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <array>
#include <cstdio>
#include <string>
#include <vector>
#pragma comment(lib, "ole32")
#pragma comment(lib, "advapi32")

namespace {
  using std::wstring;
  constexpr int count = 7;
  constexpr DWORD done = 0x53000000;
  struct handle {
    HANDLE h = nullptr;
    ~handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    bool valid() const { return h && h != INVALID_HANDLE_VALUE; }
  };

  wstring guid() {
    GUID id {};
    wchar_t text[40] {};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, text, 40)) return {};
    return text;
  }

  struct names {
    wstring stem, local, global, event, mapping, pipe, key, path;
    explicit names(const wstring &id) {
      stem = L"SunshineScope-" + id;
      local = L"Local\\" + stem;
      global = L"Global\\" + stem;
      event = stem + L"-event";
      mapping = L"Local\\" + stem + L"-map";
      pipe = L"\\\\.\\pipe\\" + stem;
      key = L"Software\\" + stem;
      // Use a fixed absolute path alongside the executable across both sessions.
      wchar_t exe[MAX_PATH] {};
      GetModuleFileNameW(nullptr, exe, MAX_PATH);
      path = wstring(exe).substr(0, wstring(exe).find_last_of(L'\\') + 1) + stem + L".tmp";
    }
  };

  struct markers {
    names n;
    std::array<handle, 6> objects;
    HKEY key = nullptr;
    bool created = false;
    explicit markers(const wstring &id): n(id) {}
    bool create() {
      objects[0].h = CreateMutexW(nullptr, FALSE, n.local.c_str());
      objects[1].h = CreateMutexW(nullptr, FALSE, n.global.c_str());
      objects[2].h = CreateEventW(nullptr, TRUE, TRUE, n.event.c_str());
      objects[3].h = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 4096, n.mapping.c_str());
      objects[4].h = CreateNamedPipeW(n.pipe.c_str(), PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                       PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1, 128, 128, 0, nullptr);
      objects[5].h = CreateFileW(n.path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                  nullptr, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
      for (const auto &obj : objects) if (!obj.valid()) return false;
      DWORD disposition = 0;
      created = RegCreateKeyExW(HKEY_CURRENT_USER, n.key.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
                                KEY_READ, nullptr, &key, &disposition) == ERROR_SUCCESS && disposition == REG_CREATED_NEW_KEY;
      return created;
    }
    ~markers() {
      if (key) RegCloseKey(key);
      if (created && RegDeleteKeyW(HKEY_CURRENT_USER, n.key.c_str()) != ERROR_SUCCESS) {
        fwprintf(stderr, L"Could not remove test key %ls\n", n.key.c_str());
      }
    }
  };

  // Encode 2 bits per marker. Preserve denials separately from absent names.
  DWORD observe(const names &n) {
    DWORD bits = done;
    auto record = [&](int index, DWORD status) {
      DWORD value = status == ERROR_SUCCESS ? 1 :
                    (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) ? 0 :
                    status == ERROR_ACCESS_DENIED ? 2 : 3;
      bits |= value << (2 * index);
    };
    auto check = [&](int index, HANDLE h) {
      if (!h || h == INVALID_HANDLE_VALUE) record(index, GetLastError());
      else { record(index, ERROR_SUCCESS); CloseHandle(h); }
    };
    check(0, OpenMutexW(SYNCHRONIZE, FALSE, n.local.c_str()));
    check(1, OpenMutexW(SYNCHRONIZE, FALSE, n.global.c_str()));
    check(2, OpenEventW(SYNCHRONIZE, FALSE, n.event.c_str()));
    check(3, OpenFileMappingW(FILE_MAP_READ, FALSE, n.mapping.c_str()));
    record(4, WaitNamedPipeW(n.pipe.c_str(), 100) ? ERROR_SUCCESS : GetLastError());
    check(5, CreateFileW(n.path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, 0, nullptr));
    HKEY key = nullptr;
    record(6, RegOpenKeyExW(HKEY_CURRENT_USER, n.key.c_str(), 0, KEY_READ, &key));
    if (key) RegCloseKey(key);
    return bits;
  }

  bool run(const wstring &id, int mode) {
    const char *labels[] = {"baseline", "job", "silo-assigned", "silo-at-create"};
    printf("%-15s ", labels[mode]);
    handle job;
    if (mode) {
      job.h = CreateJobObjectW(nullptr, nullptr);
      JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits {};
      limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
      if (!job.valid() || !SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof limits)) return false;
      if (mode >= 2 && !SetInformationJobObject(job.h, JobObjectCreateSilo, nullptr, 0)) return false;
    }
    STARTUPINFOEXW si {};
    si.StartupInfo.cb = sizeof(STARTUPINFOW);
    std::vector<BYTE> storage;
    DWORD flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
    if (mode == 3) {
      SIZE_T bytes = 0;
      InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
      storage.resize(bytes);
      si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
      if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &bytes)) return false;
      if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job.h, sizeof(HANDLE), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(si.lpAttributeList);
        return false;
      }
      flags |= EXTENDED_STARTUPINFO_PRESENT;
      si.StartupInfo.cb = sizeof(si);
    }
    wchar_t exe[MAX_PATH] {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    wstring cmd = L"\"" + wstring(exe) + L"\" --observe " + id;
    PROCESS_INFORMATION pi {};
    BOOL ok = CreateProcessW(exe, cmd.data(), nullptr, nullptr, FALSE, flags, nullptr, nullptr, &si.StartupInfo, &pi);
    if (si.lpAttributeList) DeleteProcThreadAttributeList(si.lpAttributeList);
    if (!ok) return false;
    handle process {pi.hProcess}, thread {pi.hThread};
    BOOL member = FALSE;
    SILOOBJECT_BASIC_INFORMATION silo {};
    DWORD actual = 0, current = 0;
    if (!ProcessIdToSessionId(pi.dwProcessId, &actual) || !ProcessIdToSessionId(GetCurrentProcessId(), &current) ||
        actual != current || (mode && mode != 3 && !AssignProcessToJobObject(job.h, process.h)) ||
        (mode && (!IsProcessInJob(process.h, job.h, &member) || !member)) ||
        (mode >= 2 && !QueryInformationJobObject(job.h, JobObjectSiloBasicInformation, &silo, sizeof silo, nullptr)) ||
        ResumeThread(thread.h) == MAXDWORD || WaitForSingleObject(process.h, 5000) != WAIT_OBJECT_0) {
      TerminateProcess(process.h, 1);
      return false;
    }
    DWORD bits = 0;
    if (!GetExitCodeProcess(process.h, &bits) || (bits & 0xffff0000) != done) return false;
    for (int i = 0; i < count; ++i) printf("%c", "-YDX"[(bits >> (2 * i)) & 3]);
    printf(" session=%lu", actual);
    if (mode >= 2) printf(" silo=%lu server=%u", silo.SiloId, silo.IsInServerSilo);
    printf("\n");
    return true;
  }

  int matrix(const wstring &id, const char *label) {
    printf("%s | LocalMutex GlobalMutex Event LocalMap PipeAvailable File HKCU\n", label);
    int errors = 0;
    for (int mode = 0; mode < 4; ++mode) {
      if (!run(id, mode)) {
        printf("probe error=%lu\n", GetLastError());
        ++errors;
      }
    }
    return errors;
  }
}

int wmain(int argc, wchar_t **argv) {
  if (argc == 3) {
    GUID parsed {};
    if (wcslen(argv[2]) != 38 || FAILED(CLSIDFromString(argv[2], &parsed))) return 2;
    if (!wcscmp(argv[1], L"--observe")) return static_cast<int>(observe(names(argv[2])));
    if (!wcscmp(argv[1], L"--hold")) {
      markers parent(argv[2]);
      if (!parent.create()) return 3;
      handle stop {CreateEventW(nullptr, TRUE, FALSE, (parent.n.local + L"-stop").c_str())};
      if (!stop.valid()) return 4;
      printf("ready\n");
      fflush(stdout);
      return WaitForSingleObject(stop.h, 180000) == WAIT_OBJECT_0 ? 0 : 5;
    }
  }
  if (argc != 1 && (argc != 4 || wcscmp(argv[1], L"--compare"))) return 2;
  if (argc == 4) {
    GUID parsed {};
    FILE *out = nullptr;
    if (wcslen(argv[2]) != 38 || FAILED(CLSIDFromString(argv[2], &parsed)) ||
        _wfreopen_s(&out, argv[3], L"wx", stdout)) return 2;
  }
  const auto id = guid();
  markers local(id);
  if (id.empty() || !local.create()) return 3;
  int errors = matrix(id, "same-session");
  if (argc == 4) errors += matrix(argv[2], "reference");
  printf("complete observer_errors=%d\n", errors);
  return errors ? 1 : 0;
}
