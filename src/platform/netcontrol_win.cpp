// Windows: SetTcpEntry para cerrar conexiones e INetFwPolicy2 (COM) para el cortafuegos.
#include "core/netcontrol.h"

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netfw.h>

#include <algorithm>
#include <cstdio>
#include <iterator>

namespace {

std::string narrow(const wchar_t* w) {
    const int n = w ? WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr) : 0;
    if (n <= 1) return {};
    std::string s(size_t(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

class Bstr {
public:
    Bstr() = default;
    explicit Bstr(const std::string& s) {
        const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
        b_ = SysAllocStringLen(nullptr, UINT(n));
        if (b_) MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), b_, n);
    }
    ~Bstr() { SysFreeString(b_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    operator BSTR() const { return b_; }
    BSTR* out() { return &b_; }
    std::string str() const { return narrow(b_); }

private:
    BSTR b_ = nullptr;
};

template <typename T>
class Com {
public:
    Com() = default;
    ~Com() { if (p_) p_->Release(); }
    Com(const Com&) = delete;
    Com& operator=(const Com&) = delete;
    T* operator->() const { return p_; }
    T* get() const { return p_; }
    T** out() { return &p_; }

private:
    T* p_ = nullptr;
};

std::string comError(HRESULT hr) {
    if (hr == E_ACCESSDENIED) return "hace falta ejecutar como administrador";
    char buf[48];
    std::snprintf(buf, sizeof buf, "error 0x%08lX del cortafuegos", static_cast<unsigned long>(hr));
    return buf;
}

// Cortafuegos de Windows abierto para una operación.
class Firewall {
public:
    Firewall() : init_(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {
        hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(policy.out()));
        if (SUCCEEDED(hr)) hr = policy->get_Rules(rules.out());
    }
    ~Firewall() {
        releaseAll();
        if (SUCCEEDED(init_)) CoUninitialize();
    }

    struct Found { std::string name; std::string group; Block block; bool isBlock; };
    // Lista de reglas; las que no son nuestras solo llevan nombre y grupo.
    HRESULT list(std::vector<Found>& out) {
        Com<IUnknown> unk;
        HRESULT r = rules->get__NewEnum(unk.out());
        if (FAILED(r)) return r;
        Com<IEnumVARIANT> en;
        r = unk->QueryInterface(IID_PPV_ARGS(en.out()));
        if (FAILED(r)) return r;
        for (;;) {
            VARIANT v;
            VariantInit(&v);
            ULONG got = 0;
            r = en->Next(1, &v, &got);
            if (r != S_OK || !got) {
                VariantClear(&v);
                return FAILED(r) ? r : S_OK;
            }
            Com<INetFwRule> rule;
            if (v.vt == VT_DISPATCH && v.pdispVal && SUCCEEDED(v.pdispVal->QueryInterface(IID_PPV_ARGS(rule.out())))) {
                Bstr name, group;
                rule->get_Name(name.out());
                rule->get_Grouping(group.out());
                Found f{name.str(), group.str(), {}, false};
                if (f.group == kFirewallGroup) {
                    NET_FW_ACTION action = NET_FW_ACTION_ALLOW;
                    VARIANT_BOOL enabled = VARIANT_FALSE;
                    Bstr app, addr;
                    rule->get_Action(&action);
                    rule->get_Enabled(&enabled);
                    rule->get_ApplicationName(app.out());
                    rule->get_RemoteAddresses(addr.out());
                    f.isBlock = action == NET_FW_ACTION_BLOCK;
                    f.block.enabled = enabled != VARIANT_FALSE;
                    f.block.program = !app.str().empty();
                    // Windows devuelve "1.2.3.4/255.255.255.255"
                    f.block.target = f.block.program ? app.str() : addr.str().substr(0, addr.str().find('/'));
                }
                out.push_back(std::move(f));
            }
            VariantClear(&v);
        }
    }

    HRESULT add(const Block& b, bool outbound) {
        Com<INetFwRule> rule;
        HRESULT r = CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(rule.out()));
        if (FAILED(r)) return r;
        const Bstr name(blockRuleName(b, outbound)), group(kFirewallGroup), target(b.target),
            desc("Creada desde NetAnalyzer. Se puede quitar en su pestaña Bloqueos o aquí mismo.");
        // Cualquier fallo a medias (sobre todo en la dirección o el programa) daría una regla que lo bloquea todo.
        if (FAILED(r = rule->put_Name(name)) || FAILED(r = rule->put_Description(desc)) ||
            FAILED(r = rule->put_Grouping(group)) ||
            FAILED(r = b.program ? rule->put_ApplicationName(target) : rule->put_RemoteAddresses(target)) ||
            FAILED(r = rule->put_Direction(outbound ? NET_FW_RULE_DIR_OUT : NET_FW_RULE_DIR_IN)) ||
            FAILED(r = rule->put_Action(NET_FW_ACTION_BLOCK)) || FAILED(r = rule->put_Profiles(NET_FW_PROFILE2_ALL)) ||
            FAILED(r = rule->put_Enabled(VARIANT_TRUE)))
            return r;
        return rules->Add(rule.get());
    }

    // Quita nuestras reglas de ese objetivo. El sistema borra por nombre, así que no se toca ningún nombre que
    // también use una regla ajena.
    HRESULT remove(const Block& b, std::string& conflict) {
        std::vector<Found> all;
        HRESULT r = list(all);
        if (FAILED(r)) return r;
        for (const Found& f : all) {
            if (f.group != kFirewallGroup || !f.isBlock || !(f.block == b)) continue;
            if (std::any_of(all.begin(), all.end(), [&](const Found& o) { return o.name == f.name && o.group != f.group; })) {
                conflict = "hay otra regla ajena llamada \"" + f.name + "\"; quítala desde Windows";
                return E_FAIL;
            }
            if (FAILED(r = rules->Remove(Bstr(f.name)))) return r;
        }
        return S_OK;
    }

    bool enabled() {
        long profiles = 0;
        if (FAILED(policy->get_CurrentProfileTypes(&profiles))) return true;
        for (const NET_FW_PROFILE_TYPE2 p : {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC}) {
            VARIANT_BOOL on = VARIANT_TRUE;
            if ((profiles & p) && SUCCEEDED(policy->get_FirewallEnabled(p, &on)) && on == VARIANT_FALSE) return false;
        }
        return true;
    }

    HRESULT hr = E_FAIL;
    Com<INetFwPolicy2> policy;
    Com<INetFwRules> rules;

private:
    void releaseAll() {  // antes de CoUninitialize
        if (*rules.out()) (*rules.out())->Release();
        *rules.out() = nullptr;
        if (*policy.out()) (*policy.out())->Release();
        *policy.out() = nullptr;
    }
    HRESULT init_;
};

}  // namespace

bool netControlSupported() { return true; }

bool canCloseConnection(const Conn& c) {
    // SetTcpEntry solo admite IPv4.
    return c.proto == Proto::TCP && c.hasRemote() && c.raddr.family == 4 && c.laddr.family == 4 &&
           std::strcmp(c.status, "TIME_WAIT") != 0;
}

bool closeConnection(const Conn& c, std::string& err) {
    if (!canCloseConnection(c)) {
        err = "Windows solo permite cerrar conexiones TCP sobre IPv4";
        return false;
    }
    MIB_TCPROW row{};
    row.dwState = MIB_TCP_STATE_DELETE_TCB;
    std::memcpy(&row.dwLocalAddr, c.laddr.b.data(), 4);
    std::memcpy(&row.dwRemoteAddr, c.raddr.b.data(), 4);
    row.dwLocalPort = htons(c.lport);
    row.dwRemotePort = htons(c.rport);
    const DWORD r = SetTcpEntry(&row);
    if (r == NO_ERROR) return true;
    // Sin privilegios devuelve 317 en lugar de "acceso denegado".
    err = r == ERROR_ACCESS_DENIED || r == ERROR_MR_MID_NOT_FOUND ? "hace falta ejecutar como administrador"
                                                                  : "error " + std::to_string(r);
    return false;
}

bool listBlocks(std::vector<Block>& out, bool& firewallOn, std::string& err) {
    Firewall fw;
    std::vector<Firewall::Found> all;
    HRESULT r = fw.hr;
    if (SUCCEEDED(r)) r = fw.list(all);
    if (FAILED(r)) {
        err = comError(r);
        return false;
    }
    firewallOn = fw.enabled();
    for (const auto& f : all) {
        if (f.group != kFirewallGroup || !f.isBlock) continue;
        const auto it = std::find(out.begin(), out.end(), f.block);
        if (it == out.end()) out.push_back(f.block);
        else it->enabled = it->enabled && f.block.enabled;  // entrada y salida se muestran como un solo bloqueo
    }
    return true;
}

bool addBlock(const Block& b, std::string& err) {
    if (err = blockRefusal(b); !err.empty()) return false;
    Firewall fw;
    if (FAILED(fw.hr)) {
        err = comError(fw.hr);
        return false;
    }
    NET_FW_MODIFY_STATE state = NET_FW_MODIFY_STATE_OK;
    if (SUCCEEDED(fw.policy->get_LocalPolicyModifyState(&state)) && state == NET_FW_MODIFY_STATE_GP_OVERRIDE) {
        err = "el cortafuegos lo gestiona tu organización y no aplicaría la regla";
        return false;
    }
    std::string conflict;
    HRESULT r = fw.remove(b, conflict);  // por si ya existía desactivado o a medias
    if (SUCCEEDED(r)) r = fw.add(b, true);
    if (SUCCEEDED(r) && FAILED(r = fw.add(b, false))) fw.remove(b, conflict);  // o las dos o ninguna
    if (SUCCEEDED(r)) return true;
    err = conflict.empty() ? comError(r) : conflict;
    return false;
}

bool removeBlock(const Block& b, std::string& err) {
    Firewall fw;
    std::string conflict;
    const HRESULT r = FAILED(fw.hr) ? fw.hr : fw.remove(b, conflict);
    if (SUCCEEDED(r)) return true;
    err = conflict.empty() ? comError(r) : conflict;
    return false;
}
