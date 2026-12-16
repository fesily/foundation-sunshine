// Standalone Win32 GUI control experiment. Build from a VS x64 developer prompt:
// cl /EHsc /std:c++17 /W4 /MT child_session_probe.cpp
// Run in the target interactive session: child_session_probe.exe SESSION_ID RESULT_FILE
// Add --child-input only in a disposable child session to test a synthetic F24 key.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d11.h>
#include <dwmapi.h>
#include <dxgi1_2.h>
#include <wrl/client.h>
#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "user32")
#pragma comment(lib, "gdi32")
#pragma comment(lib, "dwmapi")
#pragma comment(lib, "d3d11")
#pragma comment(lib, "dxgi")

using Microsoft::WRL::ComPtr;

namespace {
  constexpr wchar_t window_class[] = L"SunshineChildSessionProbe";
  constexpr UINT sample_ack = WM_APP + 1;
  bool received_key;
  bool phase;

  LRESULT CALLBACK window_proc(HWND window, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
      case WM_KEYDOWN:
        if (w == VK_F24) {
          received_key = true;
        }
        break;
      case sample_ack:
        return received_key;
      case WM_TIMER:
        phase = !phase;
        InvalidateRect(window, nullptr, FALSE);
        return 0;
      case WM_PAINT: {
        PAINTSTRUCT ps {};
        HDC dc = BeginPaint(window, &ps);
        SetDCBrushColor(dc, phase ? RGB(221, 40, 77) : RGB(32, 186, 219));
        FillRect(dc, &ps.rcPaint, (HBRUSH) GetStockObject(DC_BRUSH));
        SetBkMode(dc, TRANSPARENT);
        TextOutW(dc, 8, 8, L"Sunshine GUI probe", 18);
        EndPaint(window, &ps);
        return 0;
      }
      case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, msg, w, l);
  }

  int draw() {
    WNDCLASSW wc {};
    wc.lpfnWndProc = window_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = window_class;
    if (!RegisterClassW(&wc)) return 11;
    HWND window = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, window_class, L"GUI probe",
                                   WS_POPUP | WS_VISIBLE, 48, 72, 240, 96, nullptr, nullptr, wc.hInstance, nullptr);
    if (!window) return 12;
    SetForegroundWindow(window);
    if (!SetTimer(window, 1, 150, nullptr)) return 13;
    MSG msg {};
    const auto deadline = GetTickCount64() + 12000;
    while (GetTickCount64() < deadline && GetMessageW(&msg, nullptr, 0, 0) > 0) {
      DispatchMessageW(&msg);
    }
    return 0;
  }

  // Track only two known marker colors. Never save desktop pixels.
  unsigned marker(int r, int g, int b) {
    // HDR tone mapping can change all three absolute sRGB values.
    if (r > g + 48 && r > b + 32) return 1;
    if (b > r + 48 && g > r + 32) return 2;
    return 0;
  }

  HRESULT duplicate(POINT pt, unsigned &seen) {
    ComPtr<IDXGIFactory1> factory;
    HRESULT hr = CreateDXGIFactory1(IID_PPV_ARGS(&factory));
    if (FAILED(hr)) return hr;
    ComPtr<IDXGIAdapter1> adapter;
    ComPtr<IDXGIOutput1> output;
    DXGI_OUTPUT_DESC desc {};
    for (UINT a = 0; !output && factory->EnumAdapters1(a, &adapter) == S_OK; ++a) {
      ComPtr<IDXGIOutput> candidate;
      for (UINT b = 0; adapter->EnumOutputs(b, &candidate) == S_OK; ++b) {
        if (SUCCEEDED(candidate->GetDesc(&desc)) && desc.AttachedToDesktop &&
            PtInRect(&desc.DesktopCoordinates, pt) && SUCCEEDED(candidate.As(&output))) break;
      }
    }
    if (!output) return DXGI_ERROR_NOT_FOUND;
    if (desc.Rotation != DXGI_MODE_ROTATION_IDENTITY) return DXGI_ERROR_UNSUPPORTED;
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    hr = D3D11CreateDevice(adapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr, 0, nullptr, 0,
                           D3D11_SDK_VERSION, &device, nullptr, &context);
    if (FAILED(hr)) return hr;
    ComPtr<IDXGIOutputDuplication> dup;
    hr = output->DuplicateOutput(device.Get(), &dup);
    if (FAILED(hr)) return hr;
    D3D11_TEXTURE2D_DESC td {};
    td.Width = td.Height = td.MipLevels = td.ArraySize = td.SampleDesc.Count = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.Usage = D3D11_USAGE_STAGING;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ComPtr<ID3D11Texture2D> pixel;
    hr = device->CreateTexture2D(&td, nullptr, &pixel);
    if (FAILED(hr)) return hr;
    UINT x = pt.x - desc.DesktopCoordinates.left;
    UINT y = pt.y - desc.DesktopCoordinates.top;
    const D3D11_BOX box {x, y, 0, x + 1, y + 1, 1};
    const auto end = GetTickCount64() + 2000;
    while (seen != 3 && GetTickCount64() < end) {
      DXGI_OUTDUPL_FRAME_INFO info {};
      ComPtr<IDXGIResource> frame;
      hr = dup->AcquireNextFrame(250, &info, &frame);
      if (hr == DXGI_ERROR_WAIT_TIMEOUT) continue;
      if (FAILED(hr)) return hr;
      ComPtr<ID3D11Texture2D> image;
      hr = frame.As(&image);
      if (SUCCEEDED(hr)) {
        context->CopySubresourceRegion(pixel.Get(), 0, 0, 0, 0, image.Get(), 0, &box);
      }
      dup->ReleaseFrame();
      if (FAILED(hr)) return hr;
      D3D11_MAPPED_SUBRESOURCE mapped {};
      hr = context->Map(pixel.Get(), 0, D3D11_MAP_READ, 0, &mapped);
      if (FAILED(hr)) return hr;
      auto p = static_cast<const BYTE *>(mapped.pData);
      seen |= marker(p[2], p[1], p[0]);
      context->Unmap(pixel.Get(), 0);
    }
    return seen == 3 ? S_OK : S_FALSE;
  }

  struct target {
    DWORD pid;
    HWND window;
  };

  BOOL CALLBACK find_window(HWND window, LPARAM param) {
    auto &t = *reinterpret_cast<target *>(param);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    wchar_t name[80] {};
    if (pid == t.pid && IsWindowVisible(window) && GetClassNameW(window, name, 80) && !wcscmp(name, window_class)) {
      t.window = window;
      return FALSE;
    }
    return TRUE;
  }

  struct handle {
    HANDLE value = nullptr;
    ~handle() { if (value) CloseHandle(value); }
  };

  bool experiment(int mode, bool input, DWORD session) {
    const char *labels[] = {"baseline", "job", "silo-assigned", "silo-at-create"};
    printf("mode=%s ", labels[mode]);
    handle job;
    if (mode) {
      job.value = CreateJobObjectW(nullptr, nullptr);
      JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits {};
      limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
      if (!job.value || !SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof limits)) {
        printf("job_error=%lu\n", GetLastError());
        return false;
      }
      if (mode >= 2) {
        SILOOBJECT_BASIC_INFORMATION silo {};
        if (!SetInformationJobObject(job.value, JobObjectCreateSilo, nullptr, 0) ||
            !QueryInformationJobObject(job.value, JobObjectSiloBasicInformation, &silo, sizeof silo, nullptr)) {
          printf("silo_error=%lu\n", GetLastError());
          return false;
        }
        printf("silo=%lu IsInServerSilo=%u ", silo.SiloId, silo.IsInServerSilo);
      }
    }
    wchar_t path[MAX_PATH] {};
    if (!GetModuleFileNameW(nullptr, path, MAX_PATH)) return false;
    auto cmd = L"\"" + std::wstring(path) + L"\" --draw";
    STARTUPINFOEXW si {};
    si.StartupInfo.cb = sizeof(STARTUPINFOW);
    DWORD flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
    std::vector<BYTE> storage;
    if (mode == 3) {
      SIZE_T bytes = 0;
      InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
      storage.resize(bytes);
      si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
      if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &bytes)) return false;
      if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                     &job.value, sizeof(HANDLE), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(si.lpAttributeList);
        return false;
      }
      flags |= EXTENDED_STARTUPINFO_PRESENT;
      si.StartupInfo.cb = sizeof(si);
    }
    PROCESS_INFORMATION pi {};
    BOOL created = CreateProcessW(path, cmd.data(), nullptr, nullptr, FALSE, flags,
                                  nullptr, nullptr, &si.StartupInfo, &pi);
    DWORD create_error = GetLastError();
    if (si.lpAttributeList) DeleteProcThreadAttributeList(si.lpAttributeList);
    if (!created) {
      printf("create_error=%lu\n", create_error);
      return false;
    }
    handle process {pi.hProcess}, thread {pi.hThread};
    BOOL member = FALSE;
    if (mode && ((mode != 3 && !AssignProcessToJobObject(job.value, pi.hProcess)) ||
                 !IsProcessInJob(pi.hProcess, job.value, &member) || !member)) {
      printf("assignment_error=%lu\n", GetLastError());
      TerminateProcess(pi.hProcess, 1);
      return false;
    }
    DWORD actual = MAXDWORD;
    ProcessIdToSessionId(pi.dwProcessId, &actual);
    printf("pid=%lu session=%lu assigned=%d ", pi.dwProcessId, actual, member);
    if (actual != session || ResumeThread(pi.hThread) == MAXDWORD) {
      TerminateProcess(pi.hProcess, 1);
      return false;
    }
    target t {pi.dwProcessId, nullptr};
    for (int i = 0; i < 80 && !t.window && WaitForSingleObject(pi.hProcess, 50) == WAIT_TIMEOUT; ++i) {
      EnumWindows(find_window, reinterpret_cast<LPARAM>(&t));
    }
    if (!t.window) {
      DWORD exit_code = 0;
      GetExitCodeProcess(pi.hProcess, &exit_code);
      printf("no_window exit=0x%08lx\n", exit_code);
      return false;
    }
    POINT pt {120, 56};
    ClientToScreen(t.window, &pt);
    unsigned gdi = 0, dxgi = 0;
    for (int i = 0; i < 25 && gdi != 3; ++i) {
      Sleep(60);
      HDC dc = GetDC(nullptr);
      COLORREF pixel = GetPixel(dc, pt.x, pt.y);
      ReleaseDC(nullptr, dc);
      gdi |= marker(GetRValue(pixel), GetGValue(pixel), GetBValue(pixel));
    }
    HRESULT hr = duplicate(pt, dxgi);
    int ack = -1;
    if (input && GetForegroundWindow() == t.window) {
      INPUT events[2] {};
      events[0].type = events[1].type = INPUT_KEYBOARD;
      events[0].ki.wVk = events[1].ki.wVk = VK_F24;
      events[1].ki.dwFlags = KEYEVENTF_KEYUP;
      ack = 0;
      if (SendInput(2, events, sizeof(INPUT)) == 2) {
        Sleep(120);
        DWORD_PTR result = 0;
        if (SendMessageTimeoutW(t.window, sample_ack, 0, 0, SMTO_ABORTIFHUNG, 500, &result) && result == 1) ack = 1;
      }
    }
    printf("enum=1 gdi_mask=%u dxgi_mask=%u hr=0x%08lx f24=%d\n", gdi, dxgi, hr, ack);
    PostMessageW(t.window, WM_CLOSE, 0, 0);
    WaitForSingleObject(pi.hProcess, 1000);
    return dxgi == 3 && gdi == 3 && (!input || ack == 1);
  }
}

int wmain(int argc, wchar_t **argv) {
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  if (argc == 2 && !wcscmp(argv[1], L"--draw")) return draw();
  if (argc != 3 && argc != 4) return 2;
  DWORD session = MAXDWORD;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || !session ||
      session != wcstoul(argv[1], nullptr, 10)) return 3;
  bool input = argc == 4 && !wcscmp(argv[3], L"--child-input") && session != WTSGetActiveConsoleSessionId();
  FILE *out = nullptr;
  if (_wfreopen_s(&out, argv[2], L"wx", stdout)) return 4;
  setvbuf(stdout, nullptr, _IONBF, 0);
  wchar_t station[128] {}, desk[128] {};
  DWORD bytes = 0;
  GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, station, sizeof station, &bytes);
  GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, desk, sizeof desk, &bytes);
  BOOL composition = FALSE;
  DwmIsCompositionEnabled(&composition);
  printf("observer=%lu session=%lu station=%ls desktop=%ls composition=%d\n",
         GetCurrentProcessId(), session, station, desk, composition);
  int failures = 0;
  for (int mode = 0; mode < 4; ++mode) {
    if (!experiment(mode, input, session)) ++failures;
  }
  printf("complete failures=%d\n", failures);
  return failures ? 1 : 0;
}
