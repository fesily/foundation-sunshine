// cl /std:c++17 /EHsc /MT /W4 servercore_window_probe.cpp
// Run in both the interactive session and the container. Pass a unique window
// title and check for that title and PID from a separate desktop observer.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>

#pragma comment(lib, "user32")

int wmain(int argc, wchar_t **argv) {
  if (argc != 2 || !argv[1][0]) return 2;
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
  setvbuf(stdout, nullptr, _IONBF, 0);
  DWORD session = MAXDWORD;
  ProcessIdToSessionId(GetCurrentProcessId(), &session);
  wprintf(L"pid=%lu session=%lu ", GetCurrentProcessId(), session);
  SILOOBJECT_BASIC_INFORMATION silo {};
  if (QueryInformationJobObject(nullptr, JobObjectSiloBasicInformation, &silo, sizeof silo, nullptr)) {
    wprintf(L"silo=%lu in_server_silo=%u\n", silo.SiloId, silo.IsInServerSilo);
  } else {
    wprintf(L"silo_query_error=%lu\n", GetLastError());
  }
  wchar_t station[128] {}, desktop[128] {};
  DWORD bytes = 0;
  HWINSTA ws = GetProcessWindowStation();
  HDESK desk = GetThreadDesktop(GetCurrentThreadId());
  GetUserObjectInformationW(ws, UOI_NAME, station, sizeof station, &bytes);
  GetUserObjectInformationW(desk, UOI_NAME, desktop, sizeof desktop, &bytes);
  USEROBJECTFLAGS flags {};
  BOOL known = GetUserObjectInformationW(ws, UOI_FLAGS, &flags, sizeof flags, &bytes);
  wprintf(L"station=%ls desktop=%ls station_visible=%d monitors=%d\n", station, desktop,
          known ? int((flags.dwFlags & WSF_VISIBLE) != 0) : -1, GetSystemMetrics(SM_CMONITORS));
  HWND window = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, L"STATIC", argv[1],
                                WS_POPUP | WS_BORDER | WS_VISIBLE | SS_CENTER | SS_CENTERIMAGE,
                                64, 60, 360, 80, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
  if (!window) {
    wprintf(L"create_error=%lu\n", GetLastError());
    Sleep(3000);
    return 3;
  }
  UpdateWindow(window);
  wprintf(L"created=1 hwnd=%p visible_style=%d\n", window, IsWindowVisible(window));
  const ULONGLONG end = GetTickCount64() + 5000;
  MSG msg {};
  while (GetTickCount64() < end && IsWindow(window)) {
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    Sleep(25);
  }
  DestroyWindow(window);
  return 0;
}
