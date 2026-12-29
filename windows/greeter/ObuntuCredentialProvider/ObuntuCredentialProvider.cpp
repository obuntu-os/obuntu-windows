// Obuntu Credential Provider v2 (`ICredentialProvider` + `ICredentialProviderCredential2`)
// Security model:
// - NEVER bypasses Windows authentication, Windows Hello, PIN, BitLocker, or Winlogon!
// - Renders an Obuntu-branded sign-in tile for every local/Microsoft/domain user inside
//   official `LogonUI.exe`, packing credentials with official `CredPackAuthenticationBufferW`
//   for both `CPUS_LOGON` and `CPUS_UNLOCK_WORKSTATION`.
// - Opt-in ONLY via `obuntu-win greeter install-experimental --experimental-credential-provider`
//   (uninstall anytime via `obuntu-win greeter uninstall`).

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <wincred.h>
#include <propkey.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <cmath>
#include <new>
#include <vector>

// {7E4D8B12-4F3A-4E81-9C25-0B0A7010B011}
static const GUID CLSID_ObuntuCredentialProvider = {
    0x7e4d8b12, 0x4f3a, 0x4e81, { 0x9c, 0x25, 0x0b, 0x0a, 0x70, 0x10, 0xb0, 0x11 }
};

static LONG g_dllRefCount = 0;

/// Programmatically synthesizes a crisp 192x192 32-bit DIB Obuntu Obsidian emblem HBITMAP
/// (#0a0b0e background, #161d2b inner disc, #38bdf8 cyan Obuntu ring) — zero external files!
static HBITMAP createObuntuEmblemBitmap() {
    constexpr int kSize = 192;
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = kSize;
    bmi.bmiHeader.biHeight = -kSize; // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP hbmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!hbmp || !bits) return nullptr;

    auto* px = static_cast<DWORD*>(bits);
    const float cx = (kSize - 1) * 0.5f;
    const float cy = (kSize - 1) * 0.5f;

    auto packBgra = [](BYTE r, BYTE g, BYTE b, BYTE a) -> DWORD {
        return (static_cast<DWORD>(a) << 24)
             | (static_cast<DWORD>(r) << 16)
             | (static_cast<DWORD>(g) << 8)
             | static_cast<DWORD>(b);
    };

    const DWORD colBg = packBgra(0x0A, 0x0B, 0x0E, 0xFF);      // #0a0b0e Obsidian
    const DWORD colSurface = packBgra(0x14, 0x1B, 0x29, 0xFF); // #141b29 inner surface
    const DWORD colCyan = packBgra(0x38, 0xBD, 0xF8, 0xFF);    // #38bdf8 Obuntu accent cyan
    const DWORD colGlow = packBgra(0x22, 0xC5, 0x5E, 0xFF);    // #22c55e subtle emerald dot

    for (int y = 0; y < kSize; ++y) {
        for (int x = 0; x < kSize; ++x) {
            const float dx = x - cx;
            const float dy = y - cy;
            const float r = std::sqrt(dx * dx + dy * dy);
            DWORD c = colBg;
            if (r <= 74.0f) {
                c = colSurface;
            }
            // Crisp Obuntu 'O' ring
            if (r >= 42.0f && r <= 56.0f) {
                c = colCyan;
            }
            // Subtle emerald status accent node at top-right of the ring
            const float ndx = dx - 34.5f;
            const float ndy = dy + 34.5f;
            const float nr = std::sqrt(ndx * ndx + ndy * ndy);
            if (nr <= 9.5f) {
                c = colBg;
            }
            if (nr <= 6.5f) {
                c = colGlow;
            }
            px[y * kSize + x] = c;
        }
    }
    return hbmp;
}

enum ObuntuFieldId : DWORD {
    OBFID_TILE_IMAGE = 0,
    OBFID_TILE_LABEL = 1,
    OBFID_SUBTITLE   = 2,
    OBFID_PASSWORD   = 3,
    OBFID_SUBMIT     = 4,
    OBFID_COUNT      = 5,
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR kFieldDescriptors[OBFID_COUNT] = {
    { OBFID_TILE_IMAGE, CPFT_TILE_IMAGE,    const_cast<LPWSTR>(L"Obuntu"),               GUID_NULL },
    { OBFID_TILE_LABEL, CPFT_LARGE_TEXT,    const_cast<LPWSTR>(L"Obuntu"),               GUID_NULL },
    { OBFID_SUBTITLE,   CPFT_SMALL_TEXT,    const_cast<LPWSTR>(L"Obuntu for Windows"),   GUID_NULL },
    { OBFID_PASSWORD,   CPFT_PASSWORD_TEXT, const_cast<LPWSTR>(L"Password"),             GUID_NULL },
    { OBFID_SUBMIT,     CPFT_SUBMIT_BUTTON, const_cast<LPWSTR>(L"Sign in"),              GUID_NULL },
};

static const CREDENTIAL_PROVIDER_FIELD_STATE kFieldStates[OBFID_COUNT] = {
    CPFS_DISPLAY_IN_BOTH,
    CPFS_DISPLAY_IN_BOTH,
    CPFS_DISPLAY_IN_SELECTED_TILE,
    CPFS_DISPLAY_IN_SELECTED_TILE,
    CPFS_DISPLAY_IN_SELECTED_TILE,
};

static const CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE kFieldInteractive[OBFID_COUNT] = {
    CPFIS_NONE,
    CPFIS_NONE,
    CPFIS_NONE,
    CPFIS_FOCUSED,
    CPFIS_NONE,
};

class ObuntuCredential final : public ICredentialProviderCredential2 {
public:
    explicit ObuntuCredential(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus)
        : m_ref(1), m_cpus(cpus) {
        InterlockedIncrement(&g_dllRefCount);
        m_password[0] = L'\0';
        m_sid[0] = L'\0';
        m_displayName[0] = L'\0';
        m_qualifiedName[0] = L'\0';
    }

    ~ObuntuCredential() {
        SecureZeroMemory(m_password, sizeof(m_password));
        InterlockedDecrement(&g_dllRefCount);
    }

    HRESULT Initialize(ICredentialProviderUser* user) {
        if (!user) return E_INVALIDARG;
        LPWSTR sid = nullptr;
        if (SUCCEEDED(user->GetSid(&sid)) && sid) {
            StringCchCopyW(m_sid, ARRAYSIZE(m_sid), sid);
            CoTaskMemFree(sid);
        }
        LPWSTR qual = nullptr;
        if (SUCCEEDED(user->GetStringValue(PKEY_Identity_QualifiedUserName, &qual)) && qual) {
            StringCchCopyW(m_qualifiedName, ARRAYSIZE(m_qualifiedName), qual);
            CoTaskMemFree(qual);
        }
        LPWSTR disp = nullptr;
        if (SUCCEEDED(user->GetStringValue(PKEY_Identity_DisplayName, &disp)) && disp) {
            StringCchCopyW(m_displayName, ARRAYSIZE(m_displayName), disp);
            CoTaskMemFree(disp);
        }
        if (!m_qualifiedName[0]) {
            LPWSTR uname = nullptr;
            if (SUCCEEDED(user->GetStringValue(PKEY_Identity_UserName, &uname)) && uname) {
                WCHAR comp[128] = {};
                DWORD cLen = ARRAYSIZE(comp);
                if (wcschr(uname, L'\\') || wcschr(uname, L'@') || !GetComputerNameW(comp, &cLen)) {
                    StringCchCopyW(m_qualifiedName, ARRAYSIZE(m_qualifiedName), uname);
                } else {
                    StringCchPrintfW(m_qualifiedName, ARRAYSIZE(m_qualifiedName), L"%s\\%s", comp, uname);
                }
                if (!m_displayName[0]) {
                    StringCchCopyW(m_displayName, ARRAYSIZE(m_displayName), uname);
                }
                CoTaskMemFree(uname);
            }
        }
        if (!m_displayName[0] && m_qualifiedName[0]) {
            StringCchCopyW(m_displayName, ARRAYSIZE(m_displayName), m_qualifiedName);
        }
        return m_qualifiedName[0] ? S_OK : E_FAIL;
    }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_ref); }
    IFACEMETHODIMP_(ULONG) Release() override {
        ULONG c = InterlockedDecrement(&m_ref);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential || riid == IID_ICredentialProviderCredential2) {
            *ppv = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(LPWSTR* ppszSid) override {
        if (!ppszSid) return E_POINTER;
        if (!m_sid[0]) {
            *ppszSid = nullptr;
            return S_FALSE;
        }
        return SHStrDupW(m_sid, ppszSid);
    }

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* p) override {
        m_events = p;
        return S_OK;
    }
    IFACEMETHODIMP UnAdvise() override {
        m_events = nullptr;
        return S_OK;
    }
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
        if (pbAutoLogon) *pbAutoLogon = FALSE;
        return S_OK;
    }
    IFACEMETHODIMP SetDeselected() override { return S_OK; }

    IFACEMETHODIMP GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                 CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override {
        if (dwFieldID >= OBFID_COUNT) return E_INVALIDARG;
        if (pcpfs) *pcpfs = kFieldStates[dwFieldID];
        if (pcpfis) *pcpfis = kFieldInteractive[dwFieldID];
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz) override {
        if (!ppwsz) return E_POINTER;
        switch (dwFieldID) {
        case OBFID_TILE_LABEL: return SHStrDupW(m_displayName[0] ? m_displayName : L"Obuntu", ppwsz);
        case OBFID_SUBTITLE:
            return SHStrDupW(
                m_cpus == CPUS_UNLOCK_WORKSTATION
                    ? L"Obuntu for Windows · Unlock session"
                    : L"Obuntu for Windows · Sign in",
                ppwsz);
        case OBFID_PASSWORD:   return SHStrDupW(m_password, ppwsz);
        case OBFID_SUBMIT:     return SHStrDupW(L"Sign in", ppwsz);
        default: return E_INVALIDARG;
        }
    }
    IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) override {
        if (!phbmp) return E_POINTER;
        *phbmp = nullptr;
        if (dwFieldID == OBFID_TILE_IMAGE) {
            *phbmp = createObuntuEmblemBitmap();
            return *phbmp ? S_OK : E_OUTOFMEMORY;
        }
        return E_INVALIDARG;
    }
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override {
        if (dwFieldID == OBFID_SUBMIT && pdwAdjacentTo) {
            *pdwAdjacentTo = OBFID_PASSWORD;
            return S_OK;
        }
        return E_INVALIDARG;
    }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD dwFieldID, LPCWSTR pwz) override {
        if (dwFieldID == OBFID_PASSWORD && pwz) {
            return StringCchCopyW(m_password, ARRAYSIZE(m_password), pwz);
        }
        return E_INVALIDARG;
    }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                    LPWSTR* ppwszOptionalStatusText,
                                    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override {
        if (!pcpgsr || !pcpcs) return E_POINTER;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

        // Pack using official Windows CredPackAuthenticationBufferW — handles Local, Microsoft
        // Account, and Domain credentials cleanly for both Logon and Workstation Unlock!
        DWORD cbBuf = 0;
        CredPackAuthenticationBufferW(0, m_qualifiedName, m_password, nullptr, &cbBuf);
        if (cbBuf == 0) {
            return E_FAIL;
        }
        BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(cbBuf));
        if (!buf) return E_OUTOFMEMORY;
        if (!CredPackAuthenticationBufferW(0, m_qualifiedName, m_password, buf, &cbBuf)) {
            CoTaskMemFree(buf);
            return HRESULT_FROM_WIN32(GetLastError());
        }

        ULONG authPkg = 0;
        HANDLE lsa = nullptr;
        if (LsaConnectUntrusted(&lsa) == 0 && lsa) {
            static constexpr char kNegotiatePkg[] = "Negotiate";
            LSA_STRING pkgName{};
            pkgName.Buffer = const_cast<PCHAR>(kNegotiatePkg);
            pkgName.Length = static_cast<USHORT>(sizeof(kNegotiatePkg) - 1);
            pkgName.MaximumLength = pkgName.Length;
            LsaLookupAuthenticationPackage(lsa, &pkgName, &authPkg);
            LsaDeregisterLogonProcess(lsa);
        }

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->clsidCredentialProvider = CLSID_ObuntuCredentialProvider;
        pcpcs->cbSerialization = cbBuf;
        pcpcs->rgbSerialization = buf;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        SecureZeroMemory(m_password, sizeof(m_password));
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS ntsStatus, NTSTATUS, LPWSTR* ppwszOptionalStatusText,
                                CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override {
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
        if (ntsStatus != 0 && ppwszOptionalStatusText) {
            SHStrDupW(L"The password is incorrect. Try again.", ppwszOptionalStatusText);
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
        }
        return S_OK;
    }

private:
    LONG m_ref;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_cpus;
    ICredentialProviderCredentialEvents* m_events = nullptr;
    WCHAR m_sid[128];
    WCHAR m_displayName[128];
    WCHAR m_qualifiedName[256];
    WCHAR m_password[256];
};

class ObuntuCredentialProvider final : public ICredentialProvider, public ICredentialProviderSetUserArray {
public:
    ObuntuCredentialProvider() : m_ref(1), m_cpus(CPUS_INVALID) { InterlockedIncrement(&g_dllRefCount); }
    ~ObuntuCredentialProvider() {
        ClearCredentials();
        InterlockedDecrement(&g_dllRefCount);
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_ref); }
    IFACEMETHODIMP_(ULONG) Release() override {
        ULONG c = InterlockedDecrement(&m_ref);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        if (riid == IID_ICredentialProviderSetUserArray) {
            *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        if (cpus == CPUS_LOGON || cpus == CPUS_UNLOCK_WORKSTATION) {
            m_cpus = cpus;
            return S_OK;
        }
        return E_NOTIMPL;
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override { return E_NOTIMPL; }
    IFACEMETHODIMP Advise(ICredentialProviderEvents*, UINT_PTR) override { return S_OK; }
    IFACEMETHODIMP UnAdvise() override { return S_OK; }

    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override {
        ClearCredentials();
        if (!users) return E_INVALIDARG;
        DWORD count = 0;
        if (FAILED(users->GetCount(&count)) || count == 0) return S_OK;
        for (DWORD i = 0; i < count; ++i) {
            ICredentialProviderUser* u = nullptr;
            if (SUCCEEDED(users->GetAt(i, &u)) && u) {
                auto* cred = new (std::nothrow) ObuntuCredential(m_cpus);
                if (cred) {
                    if (SUCCEEDED(cred->Initialize(u))) {
                        m_creds.push_back(cred);
                    } else {
                        cred->Release();
                    }
                }
                u->Release();
            }
        }
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override {
        if (!pdwCount) return E_POINTER;
        *pdwCount = OBFID_COUNT;
        return S_OK;
    }
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override {
        if (dwIndex >= OBFID_COUNT || !ppcpfd) return E_INVALIDARG;
        auto* out = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!out) return E_OUTOFMEMORY;
        *out = kFieldDescriptors[dwIndex];
        SHStrDupW(kFieldDescriptors[dwIndex].pszLabel, &out->pszLabel);
        *ppcpfd = out;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;
        *pdwCount = static_cast<DWORD>(m_creds.size());
        *pdwDefault = (m_creds.size() == 1) ? 0 : CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override {
        if (dwIndex >= m_creds.size() || !ppcpc) return E_INVALIDARG;
        return m_creds[dwIndex]->QueryInterface(IID_PPV_ARGS(ppcpc));
    }

private:
    void ClearCredentials() {
        for (auto* c : m_creds) {
            if (c) c->Release();
        }
        m_creds.clear();
    }
    LONG m_ref;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_cpus;
    std::vector<ObuntuCredential*> m_creds;
};

class ObuntuClassFactory final : public IClassFactory {
public:
    ObuntuClassFactory() : m_ref(1) { InterlockedIncrement(&g_dllRefCount); }
    ~ObuntuClassFactory() { InterlockedDecrement(&g_dllRefCount); }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_ref); }
    IFACEMETHODIMP_(ULONG) Release() override {
        ULONG c = InterlockedDecrement(&m_ref);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* p = new (std::nothrow) ObuntuCredentialProvider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL lock) override {
        if (lock) InterlockedIncrement(&g_dllRefCount);
        else InterlockedDecrement(&g_dllRefCount);
        return S_OK;
    }
private:
    LONG m_ref;
};

STDAPI DllCanUnloadNow() { return g_dllRefCount > 0 ? S_FALSE : S_OK; }

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (rclsid != CLSID_ObuntuCredentialProvider) return CLASS_E_CLASSNOTAVAILABLE;
    auto* f = new (std::nothrow) ObuntuClassFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}
