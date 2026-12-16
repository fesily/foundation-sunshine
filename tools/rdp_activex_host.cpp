#include "tools/rdp_activex_host.h"

#include "tools/child_session.h"

#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

namespace child_session {
  namespace {
    constexpr GUID clsid_msrdpclient10 {
      0xA0C63C30, 0xF08D, 0x4AB4, { 0x90, 0x7C, 0x34, 0x90, 0x5D, 0x77, 0x0C, 0x7D }
    };
    constexpr GUID diid_imstscaxevents {
      0x336D5562, 0xEFA8, 0x482E, { 0x8C, 0xB3, 0xC5, 0xC0, 0xFC, 0x7A, 0x7D, 0xB6 }
    };
    constexpr GUID iid_imsrdpextendedsettings {
      0x302D8188, 0x0052, 0x4807, { 0x80, 0x6A, 0x36, 0x2B, 0x62, 0x8F, 0x9A, 0xC5 }
    };
    constexpr GUID iid_imsrdpclientnonscriptable {
      0x2F079C4C, 0x87B2, 0x4AFD, { 0x97, 0xAB, 0x20, 0xCD, 0xB4, 0x30, 0x38, 0xAE }
    };

    // IMsRdpExtendedSettings (mstscax.idl). Only the two property accessors are used.
    struct IMsRdpExtendedSettings : IUnknown {
      virtual HRESULT STDMETHODCALLTYPE put_Property(BSTR propertyName, VARIANT *value) = 0;
      virtual HRESULT STDMETHODCALLTYPE get_Property(BSTR propertyName, VARIANT *value) = 0;
    };

    // IMsRdpClientNonScriptable : IMsTscNonScriptable. The flattened vtable order
    // must match BetterGI's interop declaration; only ClearTextPassword and
    // ResetPassword are called.
    struct IMsRdpClientNonScriptable : IUnknown {
      virtual HRESULT STDMETHODCALLTYPE put_ClearTextPassword(BSTR value) = 0;
      virtual HRESULT STDMETHODCALLTYPE put_PortablePassword(BSTR value) = 0;
      virtual HRESULT STDMETHODCALLTYPE get_PortablePassword(BSTR *value) = 0;
      virtual HRESULT STDMETHODCALLTYPE put_PortableSalt(BSTR value) = 0;
      virtual HRESULT STDMETHODCALLTYPE get_PortableSalt(BSTR *value) = 0;
      virtual HRESULT STDMETHODCALLTYPE put_BinaryPassword(BSTR value) = 0;
      virtual HRESULT STDMETHODCALLTYPE get_BinaryPassword(BSTR *value) = 0;
      virtual HRESULT STDMETHODCALLTYPE put_BinarySalt(BSTR value) = 0;
      virtual HRESULT STDMETHODCALLTYPE get_BinarySalt(BSTR *value) = 0;
      virtual HRESULT STDMETHODCALLTYPE ResetPassword() = 0;
      virtual HRESULT STDMETHODCALLTYPE NotifyRedirectDeviceChange(WPARAM wParam, LPARAM lParam) = 0;
      virtual HRESULT STDMETHODCALLTYPE SendKeys(LONG numKeys, VARIANT *keyUpStates, VARIANT *keyData) = 0;
    };

    struct variant_holder_t {
      VARIANT value;
      variant_holder_t() {
        VariantInit(&value);
      }
      ~variant_holder_t() {
        VariantClear(&value);
      }
      variant_holder_t(const variant_holder_t &) = delete;
      variant_holder_t &operator=(const variant_holder_t &) = delete;
    };

    std::wstring
    format_hresult(HRESULT hr) {
      wchar_t buffer[32] = {};
      swprintf_s(buffer, L"0x%08X", static_cast<unsigned long>(hr));
      return buffer;
    }

    std::wstring
    describe_hresult(const wchar_t *stage, HRESULT hr) {
      std::wstring text = stage ? stage : L"COM call";
      text += L" failed: ";
      text += format_hresult(hr);
      return text;
    }

    template <typename T>
    struct com_holder_t {
      T *value = nullptr;
      ~com_holder_t() {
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

    HRESULT
    get_dispid(IDispatch *dispatch, const wchar_t *name, DISPID &id) {
      if (!dispatch || !name) {
        return E_INVALIDARG;
      }
      LPOLESTR names[] = { const_cast<LPOLESTR>(name) };
      return dispatch->GetIDsOfNames(IID_NULL, names, 1, LOCALE_USER_DEFAULT, &id);
    }

    HRESULT
    set_property(IDispatch *dispatch, const wchar_t *name, VARIANT *value) {
      DISPID id = 0;
      const HRESULT hr = get_dispid(dispatch, name, id);
      if (FAILED(hr)) {
        return hr;
      }
      DISPID named = DISPID_PROPERTYPUT;
      DISPPARAMS params = {};
      params.rgvarg = value;
      params.cArgs = 1;
      params.rgdispidNamedArgs = &named;
      params.cNamedArgs = 1;
      return dispatch->Invoke(id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT,
        &params, nullptr, nullptr, nullptr);
    }

    HRESULT
    get_property(IDispatch *dispatch, const wchar_t *name, VARIANT *result) {
      DISPID id = 0;
      const HRESULT hr = get_dispid(dispatch, name, id);
      if (FAILED(hr)) {
        return hr;
      }
      DISPPARAMS params = {};
      return dispatch->Invoke(id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET,
        &params, result, nullptr, nullptr);
    }

    HRESULT
    call_method(IDispatch *dispatch, const wchar_t *name, VARIANT *args, UINT argc, VARIANT *result) {
      DISPID id = 0;
      const HRESULT hr = get_dispid(dispatch, name, id);
      if (FAILED(hr)) {
        return hr;
      }
      DISPPARAMS params = {};
      params.rgvarg = args;
      params.cArgs = argc;
      return dispatch->Invoke(id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD,
        &params, result, nullptr, nullptr);
    }

    HRESULT
    set_property_bstr(IDispatch *dispatch, const wchar_t *name, const wchar_t *text) {
      variant_holder_t value;
      value.value.vt = VT_BSTR;
      value.value.bstrVal = SysAllocString(text ? text : L"");
      if (!value.value.bstrVal) {
        return E_OUTOFMEMORY;
      }
      return set_property(dispatch, name, &value.value);
    }

    HRESULT
    set_property_i4(IDispatch *dispatch, const wchar_t *name, LONG number) {
      variant_holder_t value;
      value.value.vt = VT_I4;
      value.value.lVal = number;
      return set_property(dispatch, name, &value.value);
    }

    HRESULT
    set_property_bool(IDispatch *dispatch, const wchar_t *name, bool flag) {
      variant_holder_t value;
      value.value.vt = VT_BOOL;
      value.value.boolVal = flag ? VARIANT_TRUE : VARIANT_FALSE;
      return set_property(dispatch, name, &value.value);
    }

    int
    variant_to_int(const VARIANT &value) {
      switch (value.vt) {
        case VT_I4:
          return value.lVal;
        case VT_I2:
          return value.iVal;
        case VT_UI4:
          return static_cast<int>(value.ulVal);
        case VT_UI2:
          return value.uiVal;
        case VT_INT:
          return value.intVal;
        case VT_UINT:
          return static_cast<int>(value.uintVal);
        case VT_BOOL:
          return value.boolVal != VARIANT_FALSE ? 1 : 0;
        default:
          return 0;
      }
    }

    long
    param_to_long(DISPPARAMS *params, UINT index) {
      if (!params || params->cArgs <= index) {
        return 0;
      }
      const VARIANT &value = params->rgvarg[index];
      if ((value.vt & VT_BYREF) != 0) {
        const VARTYPE base = static_cast<VARTYPE>(value.vt & ~VT_BYREF);
        if (base == VT_I4 && value.plVal) {
          return *value.plVal;
        }
        if (base == VT_BOOL && value.pboolVal) {
          return *value.pboolVal != VARIANT_FALSE ? 1 : 0;
        }
        return 0;
      }
      return variant_to_int(value);
    }

    void
    set_bool_out_param(DISPPARAMS *params, UINT index, bool flag) {
      if (!params || params->cArgs <= index) {
        return;
      }
      VARIANT &value = params->rgvarg[index];
      const VARTYPE base = static_cast<VARTYPE>(value.vt & ~VT_BYREF);
      if ((value.vt & VT_BYREF) != 0 && base == VT_BOOL && value.pboolVal) {
        *value.pboolVal = flag ? VARIANT_TRUE : VARIANT_FALSE;
      }
      else if (value.vt == VT_BOOL) {
        value.boolVal = flag ? VARIANT_TRUE : VARIANT_FALSE;
      }
    }

    void
    set_long_out_param(DISPPARAMS *params, UINT index, LONG number) {
      if (!params || params->cArgs <= index) {
        return;
      }
      VARIANT &value = params->rgvarg[index];
      const VARTYPE base = static_cast<VARTYPE>(value.vt & ~VT_BYREF);
      if ((value.vt & VT_BYREF) != 0 && base == VT_I4 && value.plVal) {
        *value.plVal = number;
      }
      else if (value.vt == VT_I4) {
        value.lVal = number;
      }
    }
  }  // namespace

  struct rdp_activex_host_impl_t;

  HWND host_site_window(rdp_activex_host_impl_t *owner);

  class host_site_t : public IOleClientSite, public IOleInPlaceSite, public IOleInPlaceFrame {
  public:
    explicit host_site_t(rdp_activex_host_impl_t *owner) : owner_(owner) {}

    // IUnknown
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
      if (!ppv) {
        return E_POINTER;
      }
      if (riid == IID_IUnknown || riid == IID_IOleClientSite) {
        *ppv = static_cast<IOleClientSite *>(this);
      }
      else if (riid == IID_IOleInPlaceSite) {
        *ppv = static_cast<IOleInPlaceSite *>(this);
      }
      else if (riid == IID_IOleInPlaceFrame) {
        *ppv = static_cast<IOleInPlaceFrame *>(this);
      }
      else if (riid == IID_IOleWindow) {
        *ppv = static_cast<IOleWindow *>(static_cast<IOleInPlaceSite *>(this));
      }
      else if (riid == IID_IOleInPlaceUIWindow) {
        *ppv = static_cast<IOleInPlaceUIWindow *>(static_cast<IOleInPlaceFrame *>(this));
      }
      else {
        *ppv = nullptr;
        return E_NOINTERFACE;
      }
      AddRef();
      return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {
      return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
    }
    ULONG STDMETHODCALLTYPE Release() override {
      const LONG remaining = InterlockedDecrement(&ref_count_);
      if (remaining == 0) {
        delete this;
      }
      return static_cast<ULONG>(remaining);
    }

    // IOleClientSite
    HRESULT STDMETHODCALLTYPE SaveObject() override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetMoniker(DWORD, DWORD, IMoniker **ppmk) override {
      if (ppmk) {
        *ppmk = nullptr;
      }
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetContainer(IOleContainer **ppContainer) override {
      if (ppContainer) {
        *ppContainer = nullptr;
      }
      return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE ShowObject() override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE OnShowWindow(BOOL) override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE RequestNewObjectLayout() override {
      return E_NOTIMPL;
    }

    // IOleWindow (shared by IOleInPlaceSite and IOleInPlaceFrame)
    HRESULT STDMETHODCALLTYPE GetWindow(HWND *phwnd) override {
      if (!phwnd) {
        return E_POINTER;
      }
      *phwnd = owner_ ? host_site_window(owner_) : nullptr;
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ContextSensitiveHelp(BOOL) override {
      return S_OK;
    }

    // IOleInPlaceSite
    HRESULT STDMETHODCALLTYPE CanInPlaceActivate() override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE OnInPlaceActivate() override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE OnUIActivate() override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetWindowContext(IOleInPlaceFrame **ppFrame, IOleInPlaceUIWindow **ppDoc,
      LPRECT lprcPosRect, LPRECT lprcClipRect, LPOLEINPLACEFRAMEINFO lpFrameInfo) override {
      if (ppFrame) {
        *ppFrame = static_cast<IOleInPlaceFrame *>(this);
        AddRef();
      }
      if (ppDoc) {
        *ppDoc = nullptr;
      }
      RECT rect = {};
      if (owner_ && host_site_window(owner_)) {
        GetClientRect(host_site_window(owner_), &rect);
      }
      if (lprcPosRect) {
        *lprcPosRect = rect;
      }
      if (lprcClipRect) {
        *lprcClipRect = rect;
      }
      if (lpFrameInfo) {
        lpFrameInfo->cb = sizeof(OLEINPLACEFRAMEINFO);
        lpFrameInfo->fMDIApp = FALSE;
        lpFrameInfo->hwndFrame = owner_ ? host_site_window(owner_) : nullptr;
        lpFrameInfo->haccel = nullptr;
        lpFrameInfo->cAccelEntries = 0;
      }
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Scroll(SIZE) override {
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE OnUIDeactivate(BOOL) override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE OnInPlaceDeactivate() override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DiscardUndoState() override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DeactivateAndUndo() override {
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE OnPosRectChange(LPCRECT) override {
      return S_OK;
    }

    // IOleInPlaceUIWindow
    HRESULT STDMETHODCALLTYPE GetBorder(LPRECT) override {
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE RequestBorderSpace(LPCBORDERWIDTHS) override {
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE SetBorderSpace(LPCBORDERWIDTHS) override {
      return S_OK;
    }

    // IOleInPlaceFrame
    HRESULT STDMETHODCALLTYPE SetActiveObject(IOleInPlaceActiveObject *, LPCOLESTR) override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE InsertMenus(HMENU, LPOLEMENUGROUPWIDTHS) override {
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE SetMenu(HMENU, HOLEMENU, HWND) override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE RemoveMenus(HMENU) override {
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE SetStatusText(LPCOLESTR) override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE EnableModeless(BOOL) override {
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE TranslateAccelerator(LPMSG, WORD) override {
      return S_FALSE;
    }

  private:
    LONG ref_count_ = 1;
    rdp_activex_host_impl_t *owner_ = nullptr;
  };

  class event_sink_t : public IDispatch {
  public:
    explicit event_sink_t(rdp_activex_host_impl_t *owner) : owner_(owner) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
      if (!ppv) {
        return E_POINTER;
      }
      if (riid == IID_IUnknown || riid == IID_IDispatch || riid == diid_imstscaxevents) {
        *ppv = static_cast<IDispatch *>(this);
        AddRef();
        return S_OK;
      }
      *ppv = nullptr;
      return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {
      return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
    }
    ULONG STDMETHODCALLTYPE Release() override {
      const LONG remaining = InterlockedDecrement(&ref_count_);
      if (remaining == 0) {
        delete this;
      }
      return static_cast<ULONG>(remaining);
    }
    HRESULT STDMETHODCALLTYPE GetTypeInfoCount(UINT *pctinfo) override {
      if (pctinfo) {
        *pctinfo = 0;
      }
      return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetTypeInfo(UINT, LCID, ITypeInfo **ppTInfo) override {
      if (ppTInfo) {
        *ppTInfo = nullptr;
      }
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetIDsOfNames(REFIID, LPOLESTR *, UINT, LCID, DISPID *) override {
      return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE Invoke(DISPID dispIdMember, REFIID, LCID, WORD, DISPPARAMS *pDispParams,
      VARIANT *, EXCEPINFO *, UINT *) override;

  private:
    LONG ref_count_ = 1;
    rdp_activex_host_impl_t *owner_ = nullptr;
  };

  struct rdp_activex_host_impl_t {
    rdp_host_options_t options;
    rdp_host_callbacks_t callbacks;
    HWND hwnd = nullptr;
    IOleObject *ole_object = nullptr;
    IDispatch *dispatch = nullptr;
    IConnectionPoint *connection_point = nullptr;
    DWORD advise_cookie = 0;
    host_site_t *site = nullptr;
    event_sink_t *sink = nullptr;
    bool ole_initialized = false;
    bool credential_applied = false;

    bool login_complete_flag = false;
    bool disconnected_flag = false;
    int disconnect_reason_value = 0;
    bool fatal_error_flag = false;
    int fatal_error_code_value = 0;
    bool logon_error_flag = false;
    int logon_error_code_value = 0;
    bool close_requested_flag = false;

    HWND window_handle() const {
      return hwnd;
    }

    void log(const std::wstring &message) const {
      if (callbacks.on_log) {
        callbacks.on_log(message);
      }
    }

    void on_event(DISPID dispid, DISPPARAMS *params);
    void set_event_flags_default();
  };

  HWND
  host_site_window(rdp_activex_host_impl_t *owner) {
    return owner ? owner->window_handle() : nullptr;
  }

  HRESULT STDMETHODCALLTYPE
  event_sink_t::Invoke(DISPID dispIdMember, REFIID, LCID, WORD, DISPPARAMS *pDispParams,
    VARIANT *, EXCEPINFO *, UINT *) {
    if (owner_) {
      owner_->on_event(dispIdMember, pDispParams);
    }
    return S_OK;
  }

  namespace {
    constexpr wchar_t host_window_class[] = L"SunshineChildSessionHostWindow";

    LRESULT CALLBACK
    host_window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
      if (message == WM_NCCREATE) {
        const auto *create = reinterpret_cast<const CREATESTRUCTW *>(lparam);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
      }
      auto *impl = reinterpret_cast<rdp_activex_host_impl_t *>(GetWindowLongPtrW(window, GWLP_USERDATA));
      if (message == WM_CLOSE) {
        if (impl) {
          impl->close_requested_flag = true;
        }
        return 0;
      }
      if (message == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
      }
      return DefWindowProcW(window, message, wparam, lparam);
    }

    bool
    ensure_window_class() {
      WNDCLASSEXW wc = {};
      wc.cbSize = sizeof(wc);
      wc.lpfnWndProc = host_window_proc;
      wc.hInstance = GetModuleHandleW(nullptr);
      wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
      wc.lpszClassName = host_window_class;
      if (RegisterClassExW(&wc) != 0) {
        return true;
      }
      return GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    }
  }  // namespace

  void
  rdp_activex_host_impl_t::set_event_flags_default() {
    login_complete_flag = false;
    disconnected_flag = false;
    disconnect_reason_value = 0;
    fatal_error_flag = false;
    fatal_error_code_value = 0;
    logon_error_flag = false;
    logon_error_code_value = 0;
  }

  void
  rdp_activex_host_impl_t::on_event(DISPID dispid, DISPPARAMS *params) {
    switch (dispid) {
      case 1:  // OnConnecting
        if (callbacks.on_connecting) {
          callbacks.on_connecting();
        }
        break;
      case 2:  // OnConnected
        if (callbacks.on_connected) {
          callbacks.on_connected();
        }
        break;
      case 3:  // OnLoginComplete
        login_complete_flag = true;
        if (callbacks.on_login_complete) {
          callbacks.on_login_complete();
        }
        break;
      case 4: {  // OnDisconnected(int disconnectReason)
        const int reason = static_cast<int>(param_to_long(params, 0));
        disconnected_flag = true;
        disconnect_reason_value = reason;
        if (callbacks.on_disconnected) {
          callbacks.on_disconnected(reason, 0);
        }
        break;
      }
      case 10: {  // OnFatalError(int errorCode)
        const int code = static_cast<int>(param_to_long(params, 0));
        fatal_error_flag = true;
        fatal_error_code_value = code;
        if (callbacks.on_fatal_error) {
          callbacks.on_fatal_error(code);
        }
        break;
      }
      case 15:  // OnConfirmClose([out] bool allowClose)
        set_bool_out_param(params, 0, true);
        break;
      case 16:  // OnReceivedTSPublicKey(publicKey, [out] bool continueLogon)
        set_bool_out_param(params, 0, true);
        break;
      case 17:  // OnAutoReconnecting(..., [out] AutoReconnectContinueState continueStatus)
        set_long_out_param(params, 0, 0);
        break;
      case 22: {  // OnLogonError(int errorCode)
        const int code = static_cast<int>(param_to_long(params, 0));
        logon_error_flag = true;
        logon_error_code_value = code;
        if (callbacks.on_logon_error) {
          callbacks.on_logon_error(code);
        }
        break;
      }
      case 33:  // OnAutoReconnected
        login_complete_flag = true;
        if (callbacks.on_login_complete) {
          callbacks.on_login_complete();
        }
        break;
      default:
        break;
    }
  }

  rdp_activex_host_t::rdp_activex_host_t() : impl_(std::make_unique<rdp_activex_host_impl_t>()) {}

  rdp_activex_host_t::~rdp_activex_host_t() {
    destroy();
  }

  bool
  rdp_activex_host_t::create(const rdp_host_options_t &options, const rdp_host_callbacks_t &callbacks,
    std::wstring &error) {
    error.clear();
    destroy();
    impl_->options = options;
    impl_->callbacks = callbacks;

    const HRESULT ole_hr = OleInitialize(nullptr);
    if (FAILED(ole_hr)) {
      error = describe_hresult(L"OleInitialize", ole_hr);
      return false;
    }
    impl_->ole_initialized = true;

    if (!ensure_window_class()) {
      error = L"RegisterClassExW failed: " + std::to_wstring(GetLastError());
      destroy();
      return false;
    }

    const int width = std::clamp(options.width, 200, 8192);
    const int height = std::clamp(options.height, 200, 8192);
    const int x = options.window_visible ? 100 : -32000;
    const int y = options.window_visible ? 100 : -32000;
    const DWORD style = options.window_visible ? WS_OVERLAPPEDWINDOW : WS_POPUP;
    const DWORD ex_style = WS_EX_TOOLWINDOW | (options.window_visible ? 0 : WS_EX_NOACTIVATE);
    impl_->hwnd = CreateWindowExW(ex_style, host_window_class, options.window_title.c_str(), style,
      x, y, width, height, nullptr, nullptr, GetModuleHandleW(nullptr), impl_.get());
    if (!impl_->hwnd) {
      error = L"CreateWindowExW failed: " + std::to_wstring(GetLastError());
      destroy();
      return false;
    }
    ShowWindow(impl_->hwnd, options.window_visible ? SW_SHOWNORMAL : SW_SHOWNOACTIVATE);
    UpdateWindow(impl_->hwnd);

    impl_->site = new host_site_t(impl_.get());

    HRESULT hr = CoCreateInstance(clsid_msrdpclient10, nullptr, CLSCTX_INPROC_SERVER,
      IID_IOleObject, reinterpret_cast<void **>(&impl_->ole_object));
    if (FAILED(hr)) {
      FORMATETC format = { CF_METAFILEPICT, nullptr, DVASPECT_CONTENT, -1, TYMED_MFPICT };
      hr = OleCreate(clsid_msrdpclient10, IID_IOleObject, OLERENDER_DRAW, &format,
        impl_->site, nullptr, reinterpret_cast<void **>(&impl_->ole_object));
    }
    if (FAILED(hr) || !impl_->ole_object) {
      error = describe_hresult(L"create MsRdpClient10", hr);
      destroy();
      return false;
    }

    hr = impl_->ole_object->SetClientSite(impl_->site);
    if (FAILED(hr)) {
      error = describe_hresult(L"SetClientSite", hr);
      destroy();
      return false;
    }
    OleSetContainedObject(impl_->ole_object, TRUE);

    RECT rect = {};
    GetClientRect(impl_->hwnd, &rect);
    hr = impl_->ole_object->DoVerb(OLEIVERB_INPLACEACTIVATE, nullptr, impl_->site, 0, impl_->hwnd, &rect);
    if (FAILED(hr)) {
      hr = impl_->ole_object->DoVerb(OLEIVERB_SHOW, nullptr, impl_->site, 0, impl_->hwnd, &rect);
    }
    if (FAILED(hr)) {
      error = describe_hresult(L"activate RDP control", hr);
      destroy();
      return false;
    }

    hr = impl_->ole_object->QueryInterface(IID_IDispatch, reinterpret_cast<void **>(&impl_->dispatch));
    if (FAILED(hr) || !impl_->dispatch) {
      error = describe_hresult(L"query IDispatch", hr);
      destroy();
      return false;
    }

    com_holder_t<IConnectionPointContainer> container;
    hr = impl_->ole_object->QueryInterface(IID_IConnectionPointContainer,
      reinterpret_cast<void **>(container.put()));
    if (FAILED(hr)) {
      error = describe_hresult(L"query IConnectionPointContainer", hr);
      destroy();
      return false;
    }
    hr = container->FindConnectionPoint(diid_imstscaxevents, &impl_->connection_point);
    if (FAILED(hr) || !impl_->connection_point) {
      error = describe_hresult(L"find IMsTscAxEvents connection point", hr);
      destroy();
      return false;
    }
    impl_->sink = new event_sink_t(impl_.get());
    hr = impl_->connection_point->Advise(impl_->sink, &impl_->advise_cookie);
    if (FAILED(hr)) {
      impl_->sink->Release();
      impl_->sink = nullptr;
      error = describe_hresult(L"advise RDP events", hr);
      destroy();
      return false;
    }

    return true;
  }

  bool
  rdp_activex_host_t::connect(std::wstring &error) {
    error.clear();
    if (!impl_->dispatch) {
      error = L"RDP control is not created";
      return false;
    }
    IDispatch *disp = impl_->dispatch;
    impl_->set_event_flags_default();

    const auto log_failed = [&](const wchar_t *stage, HRESULT hr) {
      if (FAILED(hr)) {
        impl_->log(describe_hresult(stage, hr));
      }
    };

    const auto &options = impl_->options;
    log_failed(L"set Server", set_property_bstr(disp, L"Server", L"localhost"));
    log_failed(L"set DesktopWidth", set_property_i4(disp, L"DesktopWidth", options.width));
    log_failed(L"set DesktopHeight", set_property_i4(disp, L"DesktopHeight", options.height));
    log_failed(L"set ColorDepth", set_property_i4(disp, L"ColorDepth", 32));
    log_failed(L"set ConnectingText", set_property_bstr(disp, L"ConnectingText", L"Starting Sunshine child session..."));
    log_failed(L"set DisconnectedText", set_property_bstr(disp, L"DisconnectedText", L"Sunshine child session disconnected"));

    {
      variant_holder_t secured;
      const HRESULT hr = get_property(disp, L"SecuredSettings2", &secured.value);
      if (SUCCEEDED(hr) && secured.value.vt == VT_DISPATCH && secured.value.pdispVal) {
        IDispatch *sub = secured.value.pdispVal;
        log_failed(L"set KeyboardHookMode",
          set_property_i4(sub, L"KeyboardHookMode", options.send_system_shortcuts ? 1 : 0));
        log_failed(L"set AudioRedirectionMode",
          set_property_i4(sub, L"AudioRedirectionMode", options.disable_remote_audio ? 2 : 0));
      }
      else {
        log_failed(L"get SecuredSettings2", hr);
      }
    }

    {
      variant_holder_t advanced;
      const HRESULT hr = get_property(disp, L"AdvancedSettings7", &advanced.value);
      if (SUCCEEDED(hr) && advanced.value.vt == VT_DISPATCH && advanced.value.pdispVal) {
        IDispatch *sub = advanced.value.pdispVal;
        log_failed(L"set RDPPort", set_property_i4(sub, L"RDPPort", configured_rdp_port()));
        log_failed(L"set EnableCredSspSupport", set_property_bool(sub, L"EnableCredSspSupport", true));
        log_failed(L"set EnableWindowsKey", set_property_i4(sub, L"EnableWindowsKey", 1));
        log_failed(L"set SmartSizing", set_property_bool(sub, L"SmartSizing", options.smart_sizing));
      }
      else {
        log_failed(L"get AdvancedSettings7", hr);
      }
    }

    {
      com_holder_t<IMsRdpExtendedSettings> extended;
      const HRESULT qi_hr = impl_->ole_object
                              ? impl_->ole_object->QueryInterface(iid_imsrdpextendedsettings,
                                  reinterpret_cast<void **>(extended.put()))
                              : E_FAIL;
      if (SUCCEEDED(qi_hr) && extended.get()) {
        BSTR zoom_name = SysAllocString(L"EnableZoom");
        variant_holder_t zoom;
        zoom.value.vt = VT_BOOL;
        zoom.value.boolVal = VARIANT_TRUE;
        extended->put_Property(zoom_name, &zoom.value);
        SysFreeString(zoom_name);

        BSTR child_name = SysAllocString(L"ConnectToChildSession");
        variant_holder_t connect_child;
        connect_child.value.vt = VT_BOOL;
        connect_child.value.boolVal = VARIANT_TRUE;
        const HRESULT child_hr = extended->put_Property(child_name, &connect_child.value);
        SysFreeString(child_name);
        if (FAILED(child_hr)) {
          error = describe_hresult(L"set ConnectToChildSession", child_hr);
          return false;
        }
      }
      else {
        error = describe_hresult(L"query IMsRdpExtendedSettings", qi_hr);
        return false;
      }
    }

    {
      com_holder_t<IMsRdpClientNonScriptable> non_scriptable;
      const HRESULT qi_hr = impl_->ole_object
                              ? impl_->ole_object->QueryInterface(iid_imsrdpclientnonscriptable,
                                  reinterpret_cast<void **>(non_scriptable.put()))
                              : E_FAIL;
      if (SUCCEEDED(qi_hr) && non_scriptable.get()) {
        if (options.has_credential) {
          log_failed(L"set UserName", set_property_bstr(disp, L"UserName", options.username.c_str()));
          BSTR password = SysAllocString(options.password.c_str());
          if (!password) {
            error = L"out of memory allocating password";
            return false;
          }
          const HRESULT pwd_hr = non_scriptable->put_ClearTextPassword(password);
          SysFreeString(password);
          if (FAILED(pwd_hr)) {
            error = describe_hresult(L"set ClearTextPassword", pwd_hr);
            return false;
          }
          impl_->credential_applied = true;
        }
        else if (impl_->credential_applied) {
          non_scriptable->ResetPassword();
          log_failed(L"clear UserName", set_property_bstr(disp, L"UserName", L""));
          impl_->credential_applied = false;
        }
      }
      else if (options.has_credential) {
        error = describe_hresult(L"query IMsRdpClientNonScriptable", qi_hr);
        return false;
      }
    }

    variant_holder_t result;
    const HRESULT hr = call_method(disp, L"Connect", nullptr, 0, &result.value);
    if (FAILED(hr)) {
      error = describe_hresult(L"Connect", hr);
      return false;
    }
    return true;
  }

  void
  rdp_activex_host_t::disconnect() {
    if (impl_->dispatch) {
      call_method(impl_->dispatch, L"Disconnect", nullptr, 0, nullptr);
    }
  }

  void
  rdp_activex_host_t::destroy() {
    if (!impl_) {
      return;
    }
    if (impl_->connection_point && impl_->advise_cookie != 0) {
      impl_->connection_point->Unadvise(impl_->advise_cookie);
      impl_->advise_cookie = 0;
    }
    if (impl_->connection_point) {
      impl_->connection_point->Release();
      impl_->connection_point = nullptr;
    }
    if (impl_->sink) {
      impl_->sink->Release();
      impl_->sink = nullptr;
    }
    if (impl_->ole_object && impl_->site) {
      impl_->ole_object->SetClientSite(nullptr);
      impl_->ole_object->Close(OLECLOSE_NOSAVE);
    }
    if (impl_->dispatch) {
      impl_->dispatch->Release();
      impl_->dispatch = nullptr;
    }
    if (impl_->ole_object) {
      impl_->ole_object->Release();
      impl_->ole_object = nullptr;
    }
    if (impl_->site) {
      impl_->site->Release();
      impl_->site = nullptr;
    }
    if (impl_->hwnd) {
      DestroyWindow(impl_->hwnd);
      impl_->hwnd = nullptr;
    }
    if (impl_->ole_initialized) {
      OleUninitialize();
      impl_->ole_initialized = false;
    }
  }

  void
  rdp_activex_host_t::pump() {
    MSG message = {};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
      if (message.message == WM_QUIT) {
        continue;
      }
      TranslateMessage(&message);
      DispatchMessageW(&message);
    }
  }

  void
  rdp_activex_host_t::wait_and_pump(DWORD timeout_ms) {
    const DWORD wait = MsgWaitForMultipleObjectsEx(0, nullptr, timeout_ms, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
    if (wait == WAIT_FAILED) {
      Sleep(timeout_ms);
    }
    pump();
  }

  HWND
  rdp_activex_host_t::window() const {
    return impl_->hwnd;
  }

  int
  rdp_activex_host_t::connected_state() {
    if (!impl_->dispatch) {
      return 0;
    }
    variant_holder_t value;
    if (FAILED(get_property(impl_->dispatch, L"Connected", &value.value))) {
      return 0;
    }
    return variant_to_int(value.value);
  }

  int
  rdp_activex_host_t::extended_disconnect_reason() {
    if (!impl_->dispatch) {
      return 0;
    }
    variant_holder_t value;
    if (FAILED(get_property(impl_->dispatch, L"ExtendedDisconnectReason", &value.value))) {
      return 0;
    }
    return variant_to_int(value.value);
  }

  std::wstring
  rdp_activex_host_t::error_description(int reason, int extended_reason) {
    if (!impl_->dispatch) {
      return {};
    }
    VARIANT args[2];
    VariantInit(&args[0]);
    VariantInit(&args[1]);
    args[0].vt = VT_I4;
    args[0].lVal = extended_reason;
    args[1].vt = VT_I4;
    args[1].lVal = reason;
    variant_holder_t result;
    const HRESULT hr = call_method(impl_->dispatch, L"GetErrorDescription", args, 2, &result.value);
    VariantClear(&args[0]);
    VariantClear(&args[1]);
    if (FAILED(hr)) {
      return {};
    }
    if (result.value.vt == VT_BSTR && result.value.bstrVal) {
      return result.value.bstrVal;
    }
    return {};
  }

  void
  rdp_activex_host_t::disable_input_window() {
    if (!impl_->hwnd) {
      return;
    }
    struct search_t {
      HWND found = nullptr;
    } search;
    EnumChildWindows(impl_->hwnd,
      [](HWND child, LPARAM parameter) -> BOOL {
        wchar_t text[256] = {};
        GetWindowTextW(child, text, 256);
        if (wcscmp(text, L"Input Capture Window") == 0) {
          reinterpret_cast<search_t *>(parameter)->found = child;
          return FALSE;
        }
        return TRUE;
      },
      reinterpret_cast<LPARAM>(&search));
    if (search.found) {
      EnableWindow(search.found, FALSE);
    }
  }

  bool
  rdp_activex_host_t::login_complete() const {
    return impl_->login_complete_flag;
  }

  bool
  rdp_activex_host_t::disconnected() const {
    return impl_->disconnected_flag;
  }

  int
  rdp_activex_host_t::disconnect_reason() const {
    return impl_->disconnect_reason_value;
  }

  bool
  rdp_activex_host_t::fatal_error() const {
    return impl_->fatal_error_flag;
  }

  int
  rdp_activex_host_t::fatal_error_code() const {
    return impl_->fatal_error_code_value;
  }

  bool
  rdp_activex_host_t::logon_error() const {
    return impl_->logon_error_flag;
  }

  int
  rdp_activex_host_t::logon_error_code() const {
    return impl_->logon_error_code_value;
  }

  void
  rdp_activex_host_t::clear_event_flags() {
    impl_->set_event_flags_default();
  }

  bool
  rdp_activex_host_t::close_requested() const {
    return impl_->close_requested_flag;
  }
}  // namespace child_session
