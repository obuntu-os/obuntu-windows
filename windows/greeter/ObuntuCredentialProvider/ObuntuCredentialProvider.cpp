// Obuntu Credential Provider v2 Prototype (`ICredentialProvider` + `ICredentialProviderCredential2`)
// Security model:
// - NEVER bypasses Windows authentication, Windows Hello, PIN, BitLocker, or Winlogon!
// - Renders an Obuntu-branded tile inside official `LogonUI.exe` and serializes standard
//   `KERB_INTERACTIVE_UNLOCK_LOGON` payloads to Windows LSA (`LsaLogonUser`).
// - Opt-in ONLY via `obuntu-win greeter install-experimental --experimental-credential-provider`.
//   For everyday use on Windows 11 Home/Pro with HVCI & Windows Hello, prefer `obuntu-win lockscreen apply`
//   which styles official Windows Lock Screen & LogonUI with zero SYSTEM-level unsigned DLL risk.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <new>

// {7E4D8B12-4F3A-4E81-9C25-0B0A7010B011}
static const GUID CLSID_ObuntuCredentialProvider = {
    0x7e4d8b12, 0x4f3a, 0x4e81, { 0x9c, 0x25, 0x0b, 0x0a, 0x70, 0x10, 0xb0, 0x11 }
};

static LONG g_dllRefCount = 0;

enum ObuntuFieldId : DWORD {
    OBFID_TILE_LABEL = 0,
    OBFID_SUBTITLE   = 1,
    OBFID_PASSWORD   = 2,
    OBFID_SUBMIT     = 3,
    OBFID_COUNT      = 4,
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR kFieldDescriptors[OBFID_COUNT] = {
    { OBFID_TILE_LABEL, CPFT_LARGE_TEXT,    const_cast<LPWSTR>(L"Obuntu"),               GUID_NULL },
    { OBFID_SUBTITLE,   CPFT_SMALL_TEXT,    const_cast<LPWSTR>(L"Obuntu for Windows"),   GUID_NULL },
    { OBFID_PASSWORD,   CPFT_PASSWORD_TEXT, const_cast<LPWSTR>(L"Password"),             GUID_NULL },
    { OBFID_SUBMIT,     CPFT_SUBMIT_BUTTON, const_cast<LPWSTR>(L"Sign in"),              GUID_NULL },
};

static const CREDENTIAL_PROVIDER_FIELD_STATE kFieldStates[OBFID_COUNT] = {
    CPFS_DISPLAY_IN_BOTH,
    CPFS_DISPLAY_IN_SELECTED_TILE,
    CPFS_DISPLAY_IN_SELECTED_TILE,
    CPFS_DISPLAY_IN_SELECTED_TILE,
};

static const CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE kFieldInteractive[OBFID_COUNT] = {
    CPFIS_NONE,
    CPFIS_NONE,
    CPFIS_FOCUSED,
    CPFIS_NONE,
};

class ObuntuCredential final : public ICredentialProviderCredential2 {
public:
    ObuntuCredential() : m_ref(1) {
        InterlockedIncrement(&g_dllRefCount);
        m_password[0] = L'\0';
        m_sid[0] = L'\0';
        m_userName[0] = L'\0';
        m_domain[0] = L'\0';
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
        LPWSTR name = nullptr;
        if (SUCCEEDED(user->GetStringValue(PKEY_Identity_UserName, &name)) && name) {
            StringCchCopyW(m_userName, ARRAYSIZE(m_userName), name);
            CoTaskMemFree(name);
        }
        DWORD domLen = ARRAYSIZE(m_domain);
        GetComputerNameW(m_domain, &domLen);
        return S_OK;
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
        switch (dwFieldID) {
        case OBFID_TILE_LABEL: return SHStrDupW(m_userName[0] ? m_userName : L"Obuntu", ppwsz);
        case OBFID_SUBTITLE:   return SHStrDupW(L"Obuntu for Windows · Obsidian", ppwsz);
        case OBFID_PASSWORD:   return SHStrDupW(m_password, ppwsz);
        case OBFID_SUBMIT:     return SHStrDupW(L"Sign in", ppwsz);
        default: return E_INVALIDARG;
        }
    }
    IFACEMETHODIMP GetBitmapValue(DWORD, HBITMAP* phbmp) override {
        if (phbmp) *phbmp = nullptr;
        return E_NOTIMPL;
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

        const USHORT domBytes  = static_cast<USHORT>(wcslen(m_domain) * sizeof(WCHAR));
        const USHORT userBytes = static_cast<USHORT>(wcslen(m_userName) * sizeof(WCHAR));
        const USHORT passBytes = static_cast<USHORT>(wcslen(m_password) * sizeof(WCHAR));
        const DWORD total = static_cast<DWORD>(sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + domBytes + userBytes + passBytes);

        BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(total));
        if (!buf) return E_OUTOFMEMORY;
        ZeroMemory(buf, total);

        auto* logon = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(buf);
        logon->Logon.MessageType = KerbInteractiveLogon;
        BYTE* cursor = buf + sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);

        auto writeUnicodeStr = [&](UNICODE_STRING& us, const WCHAR* src, USHORT lenBytes) {
            us.Length = lenBytes;
            us.MaximumLength = lenBytes;
            us.Buffer = reinterpret_cast<PWSTR>(cursor - buf); // Relative offset for serialized CredProv buffer
            if (lenBytes > 0) {
                memcpy(cursor, src, lenBytes);
                cursor += lenBytes;
            }
        };
        writeUnicodeStr(logon->Logon.LogonDomainName, m_domain, domBytes);
        writeUnicodeStr(logon->Logon.UserName, m_userName, userBytes);
        writeUnicodeStr(logon->Logon.Password, m_password, passBytes);

        ULONG authPkg = 0;
        HANDLE lsa = nullptr;
        if (LsaConnectUntrusted(&lsa) == 0 && lsa) {
            LSA_STRING pkgName{};
            pkgName.Buffer = const_cast<PCHAR>(NEGOSSP_NAME_A);
            pkgName.Length = static_cast<USHORT>(strlen(NEGOSSP_NAME_A));
            pkgName.MaximumLength = pkgName.Length;
            LsaLookupAuthenticationPackage(lsa, &pkgName, &authPkg);
            LsaDeregisterLogonProcess(lsa);
        }

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->clsidCredentialProvider = CLSID_ObuntuCredentialProvider;
        pcpcs->cbSerialization = total;
        pcpcs->rgbSerialization = buf;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        SecureZeroMemory(m_password, sizeof(m_password));
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS, NTSTATUS, LPWSTR* ppwszOptionalStatusText,
                                CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override {
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
        return S_OK;
    }

private:
    LONG m_ref;
    ICredentialProviderCredentialEvents* m_events = nullptr;
    WCHAR m_sid[128];
    WCHAR m_userName[128];
    WCHAR m_domain[128];
    WCHAR m_password[256];
};

class ObuntuCredentialProvider final : public ICredentialProvider, public ICredentialProviderSetUserArray {
public:
    ObuntuCredentialProvider() : m_ref(1) { InterlockedIncrement(&g_dllRefCount); }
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
        if (cpus == CPUS_LOGON || cpus == CPUS_UNLOCK_WORKSTATION) return S_OK;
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
        ICredentialProviderUser* u = nullptr;
        if (SUCCEEDED(users->GetAt(0, &u)) && u) {
            m_cred = new (std::nothrow) ObuntuCredential();
            if (m_cred) m_cred->Initialize(u);
            u->Release();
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
        auto* out = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(*out)));
        if (!out) return E_OUTOFMEMORY;
        *out = kFieldDescriptors[dwIndex];
        SHStrDupW(kFieldDescriptors[dwIndex].pszLabel, &out->pszLabel);
        *ppcpfd = out;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;
        *pdwCount = m_cred ? 1 : 0;
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override {
        if (dwIndex != 0 || !m_cred || !ppcpc) return E_INVALIDARG;
        return m_cred->QueryInterface(IID_PPV_ARGS(ppcpc));
    }

private:
    void ClearCredentials() {
        if (m_cred) { m_cred->Release(); m_cred = nullptr; }
    }
    LONG m_ref;
    ObuntuCredential* m_cred = nullptr;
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

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        // Keep DLL lightweight in LogonUI.exe
    }
    return TRUE;
}
