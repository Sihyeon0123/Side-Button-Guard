// Side Button Guard — 마우스 사이드 버튼 더블클릭(스위치 떨림) 막기
//
// 실행 방법
//   (인자 없음)      설정 창을 열어요 (처음이면 여기서 켜기·저절로 켜기를 골라요)
//                    설치된 것보다 새 버전의 exe 로 열면 저절로 업데이트해요 (관리자 확인 한 번, 설정은 그대로)
//   --run            막기를 시작해요 (창 없이 조용히, 작업 스케줄러가 로그인할 때 이걸로 켜요)
//   --status         돌고 있으면 0, 아니면 1 을 돌려줘요 (시험·스크립트용)
//   --stop           돌고 있는 막기를 꺼요
//   --install SID    [관리자] Program Files 에 복사하고, 그 사용자가 로그인할 때 켜지게 작업 스케줄러에 등록해요
//   --remove-task    [관리자] 저절로 켜기만 지워요
//   --uninstall      [관리자] 끄고, 저절로 켜기·시작 메뉴·설치 폴더를 지워요
//
// 설정은 HKCU\Software\Side-Button-Guard 에 숫자로만 (BackMs, ForwardMs, Installed, Elevated, Blocked)
// 막기를 하는 프로세스와 설정 창은 따로예요. 설정 창은 이름 붙은 이벤트로 "다시 읽기"·"끄기"를 알려요.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <stdio.h>
#include <wchar.h>

#include "debounce.h"
#include "resource.h"

#define APP_VERSION L"1.0.2"
#define APP_TITLE L"Side Button Guard"
#define APP_DIR L"Side-Button-Guard"
#define EXE_NAME L"Side-Button-Guard.exe"
#define TASK_NAME L"Side-Button-Guard"
#define LINK_NAME L"Side Button Guard.lnk"
#define REG_KEY L"Software\\Side-Button-Guard"
#define MUTEX_NAME L"Local\\SideButtonGuard.Running"
#define EV_QUIT L"Local\\SideButtonGuard.Quit"
#define EV_RELOAD L"Local\\SideButtonGuard.Reload"

#define DEFAULT_BACK_MS 200
#define DEFAULT_FWD_MS 0
#define MAX_MS 1000

// 관리자 단계에서 돌려주는 값 (설정 창이 알림 문구를 고를 때 써요)
enum { RC_OK = 0, RC_BAD_ARGS = 10, RC_NO_DIR, RC_COPY, RC_XML, RC_TASK, RC_CANCELLED = 1223, RC_ELEVATE_FAIL = 99 };

// ---------- 설정 (HKCU, 숫자만) ----------

static DWORD reg_get(const wchar_t *name, DWORD def) {
    DWORD v = 0, sz = sizeof v;
    if (RegGetValueW(HKEY_CURRENT_USER, REG_KEY, name, RRF_RT_REG_DWORD, NULL, &v, &sz) != ERROR_SUCCESS) return def;
    return v;
}

static void reg_set(const wchar_t *name, DWORD v) { RegSetKeyValueW(HKEY_CURRENT_USER, REG_KEY, name, REG_DWORD, &v, sizeof v); }

static DWORD clamp_ms(DWORD v) { return v > MAX_MS ? MAX_MS : v; }

// ---------- 공통 도우미 ----------

static BOOL self_path(wchar_t *out, DWORD n) {
    DWORD len = GetModuleFileNameW(NULL, out, n);
    return len > 0 && len < n;
}

static BOOL is_elevated(void) {
    HANDLE tok;
    TOKEN_ELEVATION e = {0};
    DWORD sz = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return FALSE;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &e, sizeof e, &sz);
    CloseHandle(tok);
    return ok && e.TokenIsElevated;
}

// 지금 사용자의 SID 글자 (LocalFree 로 풀어요)
static wchar_t *user_sid(void) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return NULL;
    BYTE buf[256];
    DWORD sz = 0;
    wchar_t *s = NULL;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof buf, &sz)) ConvertSidToStringSidW(((TOKEN_USER *)buf)->User.Sid, &s);
    CloseHandle(tok);
    return s;
}

// 이 사용자·SYSTEM·관리자만, 그리고 일반 권한 설정 창이 관리자 권한으로 도는 막기에 신호를 보낼 수 있게 (무결성 표시를 보통으로)
static BOOL make_sa(SECURITY_ATTRIBUTES *sa) {
    wchar_t *sid = user_sid();
    if (!sid) return FALSE;
    wchar_t sddl[256];
    swprintf(sddl, 256, L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%ls)S:(ML;;NW;;;ME)", sid);
    LocalFree(sid);
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) return FALSE;
    sa->nLength = sizeof *sa;
    sa->lpSecurityDescriptor = sd; // 프로세스가 끝날 때까지 써요
    sa->bInheritHandle = FALSE;
    return TRUE;
}

static BOOL guard_running(void) {
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, MUTEX_NAME);
    if (m) {
        CloseHandle(m);
        return TRUE;
    }
    return GetLastError() == ERROR_ACCESS_DENIED; // 있는데 열 권한만 없어요
}

static void signal_guard(const wchar_t *name) {
    HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
    if (e) {
        SetEvent(e);
        CloseHandle(e);
    }
}

static void stop_guard_wait(DWORD ms) {
    signal_guard(EV_QUIT);
    for (DWORD t = 0; t < ms && guard_running(); t += 50) Sleep(50);
}

// 프로그램을 창 없이 실행하고 끝나기를 기다려요 (exe 는 늘 전체 경로로)
static DWORD run_wait(const wchar_t *exe, const wchar_t *args, DWORD timeout) {
    wchar_t cmd[2048];
    swprintf(cmd, 2048, L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return (DWORD)-1;
    DWORD code = (DWORD)-1;
    if (WaitForSingleObject(pi.hProcess, timeout) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static BOOL system_exe(const wchar_t *name, wchar_t *out, DWORD n) {
    wchar_t dir[MAX_PATH];
    UINT len = GetSystemDirectoryW(dir, MAX_PATH);
    if (!len || len >= MAX_PATH) return FALSE;
    return swprintf(out, n, L"%ls\\%ls", dir, name) > 0;
}

static DWORD schtasks(const wchar_t *args) {
    wchar_t exe[MAX_PATH + 32];
    if (!system_exe(L"schtasks.exe", exe, MAX_PATH + 32)) return (DWORD)-1;
    return run_wait(exe, args, 30000);
}

// C:\Program Files\Side-Button-Guard (관리자만 고칠 수 있는 곳 — 관리자 권한으로 켜는 exe 를 일반 권한으로 바꿔치기하지 못하게)
static BOOL install_dir(wchar_t *out, DWORD n) {
    PWSTR pf = NULL;
    if (FAILED(SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, NULL, &pf))) return FALSE;
    int r = swprintf(out, n, L"%ls\\%ls", pf, APP_DIR);
    CoTaskMemFree(pf);
    return r > 0;
}

static BOOL installed_exe(wchar_t *out, DWORD n) {
    wchar_t dir[MAX_PATH];
    return install_dir(dir, MAX_PATH) && swprintf(out, n, L"%ls\\%ls", dir, EXE_NAME) > 0;
}

static BOOL link_path(wchar_t *out, DWORD n) {
    PWSTR p = NULL;
    if (FAILED(SHGetKnownFolderPath(&FOLDERID_CommonPrograms, 0, NULL, &p))) return FALSE;
    int r = swprintf(out, n, L"%ls\\%ls", p, LINK_NAME);
    CoTaskMemFree(p);
    return r > 0;
}

static BOOL file_exists(const wchar_t *p) {
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// ---------- 막기 (--run) ----------

static volatile LONG g_ms[2] = {DEFAULT_BACK_MS, DEFAULT_FWD_MS};
static sbg_btn g_btn[2];
static volatile LONG g_blocked;
static HHOOK g_hook;

static void load_settings(void) {
    InterlockedExchange(&g_ms[0], (LONG)clamp_ms(reg_get(L"BackMs", DEFAULT_BACK_MS)));
    InterlockedExchange(&g_ms[1], (LONG)clamp_ms(reg_get(L"ForwardMs", DEFAULT_FWD_MS)));
}

// 마우스 입력마다 불려요. 빨리 돌아가야 해요 (오래 걸리면 윈도우가 훅을 몰래 떼어 버려요)
static LRESULT CALLBACK mouse_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && (wp == WM_XBUTTONDOWN || wp == WM_XBUTTONUP)) {
        const MSLLHOOKSTRUCT *m = (const MSLLHOOKSTRUCT *)lp;
        WORD which = HIWORD(m->mouseData);
        // 다른 프로그램이 만들어 낸 입력은 건드리지 않아요
        if (!(m->flags & LLMHF_INJECTED) && (which == XBUTTON1 || which == XBUTTON2)) {
            int i = which == XBUTTON1 ? 0 : 1;
            uint32_t now = m->time ? m->time : GetTickCount();
            BOOL drop = wp == WM_XBUTTONDOWN ? sbg_down(&g_btn[i], now, (uint32_t)g_ms[i]) : sbg_up(&g_btn[i], now);
            if (drop) {
                if (wp == WM_XBUTTONDOWN) InterlockedIncrement(&g_blocked);
                return 1;
            }
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

// 새 훅을 먼저 건 뒤 예전 것을 떼요 (그사이 빈틈이 없게)
static void hook_on(void) {
    HHOOK n = SetWindowsHookExW(WH_MOUSE_LL, mouse_proc, GetModuleHandleW(NULL), 0);
    if (!n) return; // 못 걸었으면 예전 훅을 그대로 둬요
    if (g_hook) UnhookWindowsHookEx(g_hook);
    g_hook = n;
}

static void save_count(void) {
    static LONG saved = 0;
    LONG n = g_blocked;
    if (n != saved) {
        reg_set(L"Blocked", reg_get(L"Blocked", 0) + (DWORD)(n - saved));
        saved = n;
    }
}

static LRESULT CALLBACK guard_wnd(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_TIMER:
        if (wp == 1) save_count();
        if (wp == 2) hook_on(); // 혹시 윈도우가 떼어 냈을 때를 대비해 10분마다 다시 걸어요
        return 0;
    case WM_POWERBROADCAST:
        if (wp == PBT_APMRESUMEAUTOMATIC || wp == PBT_APMRESUMESUSPEND) hook_on(); // 절전에서 깨어나면 다시 걸어요
        return TRUE;
    case WM_ENDSESSION:
        if (wp) save_count();
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

// 윈도우 11 의 효율 모드(백그라운드 프로그램을 느리게 돌림)에서 빼요 — 훅이 늦으면 마우스가 버벅여요
static void no_throttle(void) {
    PROCESS_POWER_THROTTLING_STATE s = {0};
    s.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    s.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    s.StateMask = 0;
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &s, sizeof s);
}

static int run_guard(void) {
    SECURITY_ATTRIBUTES sa;
    SECURITY_ATTRIBUTES *psa = make_sa(&sa) ? &sa : NULL;
    HANDLE mtx = CreateMutexW(psa, FALSE, MUTEX_NAME);
    if (!mtx || GetLastError() == ERROR_ALREADY_EXISTS) return 0; // 이미 돌고 있어요
    HANDLE ev[2];
    ev[0] = CreateEventW(psa, FALSE, FALSE, EV_QUIT);
    ev[1] = CreateEventW(psa, FALSE, FALSE, EV_RELOAD);
    if (!ev[0] || !ev[1]) return 2;

    load_settings();
    SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    no_throttle();
    reg_set(L"Elevated", is_elevated() ? 1 : 0);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = guard_wnd;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SideButtonGuardWnd";
    RegisterClassW(&wc);
    // 보이지 않는 창: 절전에서 깨어남·로그아웃 알림을 받으려고만 있어요
    HWND h = CreateWindowExW(0, wc.lpszClassName, APP_TITLE, WS_POPUP, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    SetTimer(h, 1, 30 * 1000, NULL);
    SetTimer(h, 2, 10 * 60 * 1000, NULL);
    hook_on();
    if (!g_hook) return 3;

    for (;;) {
        DWORD r = MsgWaitForMultipleObjectsEx(2, ev, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (r == WAIT_OBJECT_0) break;
        if (r == WAIT_OBJECT_0 + 1) {
            load_settings();
            continue;
        }
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) goto done;
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
done:
    if (g_hook) UnhookWindowsHookEx(g_hook);
    save_count();
    CloseHandle(mtx);
    return 0;
}

// ---------- 설치 (관리자) ----------

// XML 에 넣을 글자: & < > " 만 바꿔요
static void xml_escape(const wchar_t *in, wchar_t *out, size_t n) {
    size_t o = 0;
    for (; *in && o + 7 < n; in++) {
        const wchar_t *r = NULL;
        if (*in == L'&') r = L"&amp;";
        else if (*in == L'<') r = L"&lt;";
        else if (*in == L'>') r = L"&gt;";
        else if (*in == L'"') r = L"&quot;";
        if (r)
            while (*r) out[o++] = *r++;
        else
            out[o++] = *in;
    }
    out[o] = 0;
}

static BOOL valid_sid(const wchar_t *s) {
    if (!s || wcsncmp(s, L"S-1-", 4) != 0 || wcslen(s) > 120) return FALSE;
    for (const wchar_t *p = s + 2; *p; p++)
        if (!((*p >= L'0' && *p <= L'9') || *p == L'-')) return FALSE;
    PSID sid = NULL;
    if (!ConvertStringSidToSidW(s, &sid)) return FALSE;
    LocalFree(sid);
    return TRUE;
}

// 작업 스케줄러 XML: 그 사용자가 로그인하면, 가장 높은 권한으로, 시간 제한 없이, 배터리여도, 보통 우선순위로
static BOOL write_task_xml(const wchar_t *path, const wchar_t *exe, const wchar_t *sid) {
    wchar_t ex[MAX_PATH * 6];
    xml_escape(exe, ex, MAX_PATH * 6);
    static wchar_t xml[8192];
    int n = swprintf(xml, 8192,
                     L"\xFEFF<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
                     L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
                     L"  <RegistrationInfo><Description>마우스 사이드 버튼 더블클릭 막기 (Side Button Guard)</Description></RegistrationInfo>\r\n"
                     L"  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>%ls</UserId></LogonTrigger></Triggers>\r\n"
                     L"  <Principals><Principal id=\"Author\"><UserId>%ls</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n"
                     L"  <Settings>\r\n"
                     L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
                     L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
                     L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
                     L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
                     L"    <StartWhenAvailable>false</StartWhenAvailable>\r\n"
                     L"    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n"
                     L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
                     L"    <Enabled>true</Enabled>\r\n"
                     L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
                     L"    <Priority>4</Priority>\r\n"
                     L"    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>\r\n"
                     L"  </Settings>\r\n"
                     L"  <Actions Context=\"Author\"><Exec><Command>\"%ls\"</Command><Arguments>--run</Arguments></Exec></Actions>\r\n"
                     L"</Task>\r\n",
                     sid, sid, ex);
    if (n <= 0) return FALSE;
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(f, xml, (DWORD)(n * sizeof(wchar_t)), &w, NULL) && w == (DWORD)(n * sizeof(wchar_t));
    CloseHandle(f);
    return ok;
}

static void make_shortcut(const wchar_t *target, const wchar_t *lnk) {
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return;
    IShellLinkW *sl = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl))) {
        sl->lpVtbl->SetPath(sl, target);
        sl->lpVtbl->SetDescription(sl, L"마우스 사이드 버튼 더블클릭 막기 설정");
        IPersistFile *pf = NULL;
        if (SUCCEEDED(sl->lpVtbl->QueryInterface(sl, &IID_IPersistFile, (void **)&pf))) {
            pf->lpVtbl->Save(pf, lnk, TRUE);
            pf->lpVtbl->Release(pf);
        }
        sl->lpVtbl->Release(sl);
    }
    CoUninitialize();
}

static int do_install(const wchar_t *sid) {
    if (!valid_sid(sid)) return RC_BAD_ARGS;
    wchar_t dir[MAX_PATH], exe[MAX_PATH], self[MAX_PATH], xml[MAX_PATH], args[MAX_PATH * 2], lnk[MAX_PATH];
    if (!install_dir(dir, MAX_PATH) || !installed_exe(exe, MAX_PATH) || !self_path(self, MAX_PATH)) return RC_NO_DIR;
    if (!CreateDirectoryW(dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return RC_NO_DIR;

    stop_guard_wait(3000); // 예전 버전이 돌고 있으면 끄고 바꿔요
    if (_wcsicmp(self, exe) != 0) {
        if (!CopyFileW(self, exe, FALSE)) return RC_COPY;
        wchar_t ads[MAX_PATH + 32];
        swprintf(ads, MAX_PATH + 32, L"%ls:Zone.Identifier", exe); // 인터넷에서 받은 표시는 지워요 (설치한 사본이라)
        DeleteFileW(ads);
    }
    // XML 은 관리자만 쓸 수 있는 설치 폴더에 잠깐 (임시 폴더에 두면 그사이 바꿔치기될 수 있어요)
    swprintf(xml, MAX_PATH, L"%ls\\task.xml", dir);
    if (!write_task_xml(xml, exe, sid)) return RC_XML;
    swprintf(args, MAX_PATH * 2, L"/Create /F /TN \"%ls\" /XML \"%ls\"", TASK_NAME, xml);
    DWORD rc = schtasks(args);
    DeleteFileW(xml);
    if (rc != 0) return RC_TASK;
    if (link_path(lnk, MAX_PATH)) make_shortcut(exe, lnk);
    swprintf(args, MAX_PATH * 2, L"/Run /TN \"%ls\"", TASK_NAME);
    schtasks(args);
    return RC_OK;
}

static int do_remove_task(void) {
    wchar_t args[256];
    swprintf(args, 256, L"/Delete /F /TN \"%ls\"", TASK_NAME);
    schtasks(args);
    return RC_OK;
}

static int do_uninstall(void) {
    stop_guard_wait(3000);
    do_remove_task();
    wchar_t lnk[MAX_PATH], dir[MAX_PATH], cmd[MAX_PATH + 32], args[MAX_PATH * 4];
    if (link_path(lnk, MAX_PATH)) DeleteFileW(lnk);
    // 설치 폴더는 이 프로그램과 설정 창이 끝난 뒤에 지워요 (돌고 있는 exe 는 바로 못 지워서, 2초마다 2분까지)
    if (install_dir(dir, MAX_PATH) && system_exe(L"cmd.exe", cmd, MAX_PATH + 32)) {
        swprintf(args, MAX_PATH * 4, L"\"%ls\" /c for /l %%i in (1,1,60) do @if exist \"%ls\" (rmdir /s /q \"%ls\" 2>nul & ping -n 3 127.0.0.1 >nul)", cmd, dir, dir);
        STARTUPINFOW si = {sizeof si};
        PROCESS_INFORMATION pi;
        if (CreateProcessW(cmd, args, NULL, NULL, FALSE, CREATE_NO_WINDOW | DETACHED_PROCESS, NULL, NULL, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    return RC_OK;
}

// ---------- 설정 창 ----------

static const DWORD MS_CHOICES[] = {0, 50, 80, 100, 150, 200, 250, 300, 400, 500};
#define MS_COUNT (sizeof MS_CHOICES / sizeof MS_CHOICES[0])

static DWORD elevate(HWND owner, const wchar_t *args) {
    wchar_t self[MAX_PATH];
    if (!self_path(self, MAX_PATH)) return RC_ELEVATE_FAIL;
    SHELLEXECUTEINFOW ei = {sizeof ei};
    ei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    ei.hwnd = owner;
    ei.lpVerb = L"runas";
    ei.lpFile = self;
    ei.lpParameters = args;
    ei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&ei)) return GetLastError() == ERROR_CANCELLED ? RC_CANCELLED : RC_ELEVATE_FAIL;
    HCURSOR old = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    DWORD code = RC_ELEVATE_FAIL;
    if (ei.hProcess) {
        WaitForSingleObject(ei.hProcess, 60000);
        GetExitCodeProcess(ei.hProcess, &code);
        CloseHandle(ei.hProcess);
    }
    SetCursor(old);
    return code;
}

// exe 의 파일 버전 (app.rc 의 FILEVERSION). 못 읽으면 0
static ULONGLONG file_version(const wchar_t *path) {
    DWORD dummy = 0, n = GetFileVersionInfoSizeW(path, &dummy);
    if (!n) return 0;
    void *buf = HeapAlloc(GetProcessHeap(), 0, n);
    if (!buf) return 0;
    ULONGLONG v = 0;
    VS_FIXEDFILEINFO *fi = NULL;
    UINT len = 0;
    if (GetFileVersionInfoW(path, 0, n, buf) && VerQueryValueW(buf, L"\\", (void **)&fi, &len) && fi && len >= sizeof *fi)
        v = ((ULONGLONG)fi->dwFileVersionMS << 32) | fi->dwFileVersionLS;
    HeapFree(GetProcessHeap(), 0, buf);
    return v;
}

static void version_text(ULONGLONG v, wchar_t *out, size_t n) {
    swprintf(out, n, L"%u.%u.%u", (unsigned)(v >> 48), (unsigned)((v >> 32) & 0xFFFF), (unsigned)((v >> 16) & 0xFFFF));
}

static BOOL is_installed(void) {
    wchar_t exe[MAX_PATH];
    return reg_get(L"Installed", 0) && installed_exe(exe, MAX_PATH) && file_exists(exe);
}

static void start_guard(void) {
    wchar_t args[256], self[MAX_PATH];
    if (is_installed()) {
        swprintf(args, 256, L"/Run /TN \"%ls\"", TASK_NAME);
        if (schtasks(args) == 0) {
            for (int i = 0; i < 40 && !guard_running(); i++) Sleep(50);
            if (guard_running()) return;
        }
    }
    // 저절로 켜기가 없으면 이 exe 를 일반 권한으로 켜요
    if (!self_path(self, MAX_PATH)) return;
    wchar_t cmd[MAX_PATH + 16];
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" --run", self);
    STARTUPINFOW si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (CreateProcessW(self, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        for (int i = 0; i < 40 && !guard_running(); i++) Sleep(50);
    }
}

static void fill_combo(HWND c, DWORD cur) {
    int sel = -1;
    for (size_t i = 0; i < MS_COUNT; i++) {
        wchar_t t[32];
        if (MS_CHOICES[i] == 0)
            wcscpy(t, L"막지 않기");
        else
            swprintf(t, 32, L"%lu ms", (unsigned long)MS_CHOICES[i]);
        SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)t);
        if (MS_CHOICES[i] == cur) sel = (int)i;
    }
    if (sel < 0) { // 목록에 없는 값 (직접 고친 레지스트리)도 보여 줘요
        wchar_t t[32];
        swprintf(t, 32, L"%lu ms", (unsigned long)cur);
        sel = (int)SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)t);
        SendMessageW(c, CB_SETITEMDATA, sel, cur);
    }
    for (size_t i = 0; i < MS_COUNT; i++) SendMessageW(c, CB_SETITEMDATA, i, MS_CHOICES[i]);
    SendMessageW(c, CB_SETCURSEL, sel, 0);
}

static DWORD combo_ms(HWND c) {
    LRESULT i = SendMessageW(c, CB_GETCURSEL, 0, 0);
    return i < 0 ? 0 : clamp_ms((DWORD)SendMessageW(c, CB_GETITEMDATA, i, 0));
}

static void update_status(HWND h, const wchar_t *note) {
    wchar_t t[512];
    if (guard_running()) {
        BOOL el = reg_get(L"Elevated", 0) != 0;
        swprintf(t, 512, L"● 동작 중이에요%ls%ls%ls", el ? L" · 관리자 권한 창에서도 막아요" : L"\n   관리자 권한으로 실행된 창에서는 막지 못해요 (아래 \"로그인할 때 저절로 켜기\"를 켜 주세요)",
                 note ? L"\n" : L"", note ? note : L"");
    } else {
        swprintf(t, 512, L"○ 꺼져 있어요%ls%ls", note ? L"\n" : L"", note ? note : L"");
    }
    SetDlgItemTextW(h, IDC_STATUS, t);
    swprintf(t, 512, L"지금까지 막은 누름: %lu번", (unsigned long)reg_get(L"Blocked", 0));
    SetDlgItemTextW(h, IDC_COUNT, t);
    SetDlgItemTextW(h, IDC_STOP, guard_running() ? L"끄기" : L"켜기");
}

static const wchar_t *rc_text(DWORD rc) {
    switch (rc) {
    case RC_CANCELLED: return L"관리자 확인을 취소해서 저절로 켜기는 바꾸지 않았어요.";
    case RC_NO_DIR: return L"설치 폴더(Program Files)를 만들지 못했어요.";
    case RC_COPY: return L"설치 폴더에 복사하지 못했어요. 잠시 뒤에 다시 해 주세요.";
    case RC_XML:
    case RC_TASK: return L"작업 스케줄러에 등록하지 못했어요.";
    default: return L"관리자 권한으로 처리하지 못했어요.";
    }
}

// ---------- 설정 창의 램프 ----------
// 창이 열려 있는 동안만 훅을 하나 더 걸어서, 사이드 버튼을 누르면 이름 앞의 불을 켜요.
// 막지 않고 창에 알리기만 해요 (훅 안에서는 PostMessage 만 — 빨리 끝나야 해요).
// 빨강(막음)은 창에서 고른 시간으로 따로 계산해요. 저장하기 전에도 시험해 볼 수 있어요.
// 파랑은 막을 수 없는 누름이에요: 다른 프로그램(G Hub 매크로 등)이 만든 누름, 또는 마우스 버튼이 아니라
// 키보드의 "뒤로·앞으로" 키로 들어온 누름. 왜 안 막히는지 알 수 있게 도움말 자리에 이유를 보여 줘요.

#define WM_SBG_BTN (WM_APP + 1)
#define WM_SBG_UPDATE (WM_APP + 2)
#define WM_SBG_KEY (WM_APP + 3)
#define BTN_DOWN 2
#define BTN_INJECTED 4
static ULONGLONG g_upd_from, g_upd_to; // 저절로 업데이트할 때 (설치된 버전 → 이 exe 의 버전)
enum { LAMP_OFF, LAMP_PASS, LAMP_DROP, LAMP_OTHER };

static HWND g_dlg;
static HHOOK g_lamp_hook, g_key_hook;
static sbg_btn g_pv[2];  // 0 뒤로가기(XBUTTON1) · 1 앞으로가기(XBUTTON2)
static int g_lamp[2];
static unsigned g_hits[2], g_drops[2];

static LRESULT CALLBACK lamp_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && g_dlg && (wp == WM_XBUTTONDOWN || wp == WM_XBUTTONUP)) {
        const MSLLHOOKSTRUCT *m = (const MSLLHOOKSTRUCT *)lp;
        WORD which = HIWORD(m->mouseData);
        if (which == XBUTTON1 || which == XBUTTON2)
            PostMessageW(g_dlg, WM_SBG_BTN, (which == XBUTTON1 ? 0 : 1) | (wp == WM_XBUTTONDOWN ? BTN_DOWN : 0) | ((m->flags & LLMHF_INJECTED) ? BTN_INJECTED : 0),
                         (LPARAM)(m->time ? m->time : GetTickCount()));
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

// 버튼이 키보드의 "브라우저 뒤로·앞으로" 키로 바뀌어 들어오는지 봐요 (G Hub·마우스 메모리에서 버튼을 키로 바꿔 둔 경우)
static LRESULT CALLBACK key_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && g_dlg && (wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN || wp == WM_KEYUP || wp == WM_SYSKEYUP)) {
        DWORD vk = ((const KBDLLHOOKSTRUCT *)lp)->vkCode;
        if (vk == VK_BROWSER_BACK || vk == VK_BROWSER_FORWARD)
            PostMessageW(g_dlg, WM_SBG_KEY, (vk == VK_BROWSER_BACK ? 0 : 1) | ((wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN) ? BTN_DOWN : 0), 0);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

// 막기 훅보다 먼저 불려야 막힌 누름도 보여요. 훅은 나중에 건 것이 먼저라서, 막기가 다시 걸려도 곧 앞으로 오게 몇 초마다 다시 걸어요
static void lamp_hook_on(void) {
    HHOOK n = SetWindowsHookExW(WH_MOUSE_LL, lamp_proc, GetModuleHandleW(NULL), 0);
    if (!n) return;
    if (g_lamp_hook) UnhookWindowsHookEx(g_lamp_hook);
    g_lamp_hook = n;
    HHOOK k = SetWindowsHookExW(WH_KEYBOARD_LL, key_proc, GetModuleHandleW(NULL), 0);
    if (!k) return;
    if (g_key_hook) UnhookWindowsHookEx(g_key_hook);
    g_key_hook = k;
}

static void set_lamp(HWND h, int i, int st) {
    g_lamp[i] = st;
    InvalidateRect(GetDlgItem(h, i == 0 ? IDC_BACK_LAMP : IDC_FWD_LAMP), NULL, TRUE);
}

static void show_hits(HWND h, int i) {
    wchar_t t[64];
    if (g_drops[i])
        swprintf(t, 64, L"%u번 · 막음 %u", g_hits[i], g_drops[i]);
    else
        swprintf(t, 64, L"%u번", g_hits[i]);
    SetDlgItemTextW(h, i == 0 ? IDC_BACK_HIT : IDC_FWD_HIT, t);
}

static void lamp_other(HWND h, int i, BOOL down, const wchar_t *why) {
    if (down) {
        g_hits[i]++;
        KillTimer(h, 10 + i);
        set_lamp(h, i, LAMP_OTHER);
        show_hits(h, i);
        SetDlgItemTextW(h, IDC_HELPTEXT, why);
    } else if (g_lamp[i] == LAMP_OTHER) {
        set_lamp(h, i, LAMP_OFF);
    }
}

static void on_side_key(HWND h, WPARAM wp) {
    lamp_other(h, (int)(wp & 1), (wp & BTN_DOWN) != 0,
               L"파랑: 이 버튼이 마우스 버튼이 아니라 키보드의 \"뒤로·앞으로\" 키로 들어와요. 이렇게 들어오면 막지 못해요. G Hub(또는 마우스 메모리)에서 이 버튼을 기본값으로 되돌려 주세요.");
}

static void on_side_button(HWND h, WPARAM wp, LPARAM lp) {
    int i = (int)(wp & 1);
    uint32_t now = (uint32_t)lp;
    if (wp & BTN_INJECTED) { // 막기도 이런 누름은 건드리지 않아요 (mouse_proc)
        lamp_other(h, i, (wp & BTN_DOWN) != 0,
                   L"파랑: 다른 프로그램(G Hub 매크로 등)이 만든 누름이에요. 이런 누름은 막지 않아요. G Hub 에서 이 버튼의 매크로를 꺼 주세요.");
        return;
    }
    if (wp & BTN_DOWN) {
        DWORD ms = combo_ms(GetDlgItem(h, i == 0 ? IDC_BACK : IDC_FWD));
        g_hits[i]++;
        if (sbg_down(&g_pv[i], now, ms)) {
            g_drops[i]++;
            set_lamp(h, i, LAMP_DROP);
            SetTimer(h, 10 + i, 400, NULL); // 빨강은 잠깐만
        } else {
            KillTimer(h, 10 + i);
            set_lamp(h, i, LAMP_PASS);
        }
        show_hits(h, i);
    } else {
        sbg_up(&g_pv[i], now);
        if (g_lamp[i] == LAMP_PASS) set_lamp(h, i, LAMP_OFF);
    }
}

// 램프는 원을 직접 그려요 (글자 ●보다 크고 또렷하게, 화면 배율을 따라 커져요)
static void draw_lamp(const DRAWITEMSTRUCT *d) {
    int id = (int)d->CtlID;
    if (id != IDC_BACK_LAMP && id != IDC_FWD_LAMP) return;
    int st = g_lamp[id == IDC_BACK_LAMP ? 0 : 1];
    COLORREF fill = st == LAMP_PASS ? RGB(22, 163, 74) : st == LAMP_DROP ? RGB(220, 38, 38) : st == LAMP_OTHER ? RGB(37, 99, 235) : RGB(203, 213, 225);
    COLORREF edge = st == LAMP_PASS ? RGB(21, 128, 61) : st == LAMP_DROP ? RGB(185, 28, 28) : st == LAMP_OTHER ? RGB(29, 78, 216) : RGB(148, 163, 184);
    RECT r = d->rcItem;
    FillRect(d->hDC, &r, GetSysColorBrush(COLOR_3DFACE));
    int w = r.right - r.left, h = r.bottom - r.top, n = (w < h ? w : h) - 2;
    int x = r.left + (w - n) / 2, y = r.top + (h - n) / 2;
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, n >= 20 ? 2 : 1, edge);
    HGDIOBJ ob = SelectObject(d->hDC, br), op = SelectObject(d->hDC, pen);
    Ellipse(d->hDC, x, y, x + n, y + n);
    SelectObject(d->hDC, ob);
    SelectObject(d->hDC, op);
    DeleteObject(br);
    DeleteObject(pen);
}

static INT_PTR CALLBACK dlg_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_INITDIALOG: {
        HICON ic = LoadIconW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APP));
        SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)ic);
        SendMessageW(h, WM_SETICON, ICON_SMALL, (LPARAM)ic);
        SetWindowTextW(h, APP_TITLE L" " APP_VERSION);
        SetDlgItemTextW(h, IDC_FWD_LABEL, L"앞으로가기 버튼");
        SetDlgItemTextW(h, IDC_BACK_LABEL, L"뒤로가기 버튼");
        show_hits(h, 0);
        show_hits(h, 1);
        SetDlgItemTextW(h, IDC_HELPTEXT, L"한 번 누르면 고른 시간 동안 다시 들어오는 누름을 무시해요. 보통 200ms 면 막혀요. 사이드 버튼을 누르면 앞의 불이 켜져요 (초록 들어감 · 빨강 막음 · 파랑 막을 수 없는 누름).");
        SetDlgItemTextW(h, IDC_AUTOSTART, L"로그인할 때 저절로 켜기 (아이콘 없이 조용히, 관리자 권한 창에서도 막아요 · 처음 한 번 관리자 확인)");
        SetDlgItemTextW(h, IDOK, L"저장하고 켜기");
        SetDlgItemTextW(h, IDC_UNINSTALL, L"지우기");
        SetDlgItemTextW(h, IDCANCEL, L"닫기");
        fill_combo(GetDlgItem(h, IDC_BACK), clamp_ms(reg_get(L"BackMs", DEFAULT_BACK_MS)));
        fill_combo(GetDlgItem(h, IDC_FWD), clamp_ms(reg_get(L"ForwardMs", DEFAULT_FWD_MS)));
        // 처음이면 저절로 켜기를 켜 둔 채로 보여 줘요
        BOOL first = reg_get(L"BackMs", 0xFFFFFFFF) == 0xFFFFFFFF;
        CheckDlgButton(h, IDC_AUTOSTART, (is_installed() || first) ? BST_CHECKED : BST_UNCHECKED);
        const wchar_t *note = first ? L"처음이에요. 시간을 고르고 \"저장하고 켜기\"를 눌러 주세요." : NULL;
        // 설치된 것과 다른 곳에서 열었으면 버전을 견줘요: 더 새것이면 저절로 업데이트, 더 옛것이면 알려만 줘요
        wchar_t self[MAX_PATH], inst[MAX_PATH], vt[32];
        static wchar_t old_note[160];
        if (is_installed() && self_path(self, MAX_PATH) && installed_exe(inst, MAX_PATH) && _wcsicmp(self, inst) != 0) {
            ULONGLONG sv = file_version(self), iv = file_version(inst);
            if (sv && sv > iv) {
                g_upd_from = iv;
                g_upd_to = sv;
                note = L"새 버전이라 업데이트하고 있어요. 관리자 확인 창에서 \"예\"를 눌러 주세요.";
                PostMessageW(h, WM_SBG_UPDATE, 0, 0); // 창이 뜬 뒤에 해요
            } else if (sv && sv < iv) {
                version_text(iv, vt, 32);
                swprintf(old_note, 160, L"설치된 버전(%ls)이 이 파일보다 새것이라 그대로 뒀어요.", vt);
                note = old_note;
            }
        }
        update_status(h, note);
        SetTimer(h, 1, 2000, NULL);
        g_dlg = h;
        lamp_hook_on();
        SetTimer(h, 2, 3000, NULL);
        return TRUE;
    }
    case WM_TIMER:
        if (wp == 1) update_status(h, NULL);
        if (wp == 2) lamp_hook_on();
        if (wp == 10 || wp == 11) {
            KillTimer(h, wp);
            set_lamp(h, (int)(wp - 10), LAMP_OFF);
        }
        return TRUE;
    case WM_SBG_BTN:
        on_side_button(h, wp, lp);
        return TRUE;
    case WM_SBG_KEY:
        on_side_key(h, wp);
        return TRUE;
    case WM_SBG_UPDATE: {
        // 설치할 때와 같은 길이에요: 예전 것을 끄고 바꿔 넣고 다시 켜요. 설정(HKCU)은 건드리지 않아요
        wchar_t *sid = user_sid();
        wchar_t args[200], a[32], b[32];
        static wchar_t msg[256];
        swprintf(args, 200, L"--install %ls", sid ? sid : L"");
        if (sid) LocalFree(sid);
        DWORD rc = elevate(h, args);
        version_text(g_upd_from, a, 32);
        version_text(g_upd_to, b, 32);
        if (rc == RC_OK)
            swprintf(msg, 256, L"%ls → %ls 로 업데이트했어요. 설정은 그대로예요. 받은 exe 파일은 지워도 돼요.", a, b);
        else if (rc == RC_CANCELLED)
            swprintf(msg, 256, L"업데이트를 취소했어요. 예전 버전(%ls)이 그대로 돌아요. 다시 하려면 이 파일을 다시 열어 주세요.", a);
        else
            swprintf(msg, 256, L"업데이트하지 못했어요. %ls", rc_text(rc));
        update_status(h, msg);
        return TRUE;
    }
    case WM_DRAWITEM:
        draw_lamp((const DRAWITEMSTRUCT *)lp);
        return TRUE;
    case WM_DESTROY:
        g_dlg = NULL;
        if (g_lamp_hook) UnhookWindowsHookEx(g_lamp_hook);
        if (g_key_hook) UnhookWindowsHookEx(g_key_hook);
        g_lamp_hook = g_key_hook = NULL;
        return FALSE;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDOK: {
            reg_set(L"BackMs", combo_ms(GetDlgItem(h, IDC_BACK)));
            reg_set(L"ForwardMs", combo_ms(GetDlgItem(h, IDC_FWD)));
            const wchar_t *note = L"저장했어요.";
            BOOL want = IsDlgButtonChecked(h, IDC_AUTOSTART) == BST_CHECKED, have = is_installed();
            if (want && !have) {
                wchar_t *sid = user_sid();
                wchar_t args[200];
                swprintf(args, 200, L"--install %ls", sid ? sid : L"");
                if (sid) LocalFree(sid);
                DWORD rc = elevate(h, args);
                if (rc == RC_OK) {
                    reg_set(L"Installed", 1);
                    note = L"저장했어요. 이제 로그인할 때마다 저절로 켜져요. 받은 exe 파일은 지워도 돼요 (설정은 시작 메뉴의 Side Button Guard).";
                } else {
                    note = rc_text(rc);
                    CheckDlgButton(h, IDC_AUTOSTART, BST_UNCHECKED);
                }
            } else if (!want && have) {
                DWORD rc = elevate(h, L"--remove-task");
                if (rc == RC_OK) {
                    reg_set(L"Installed", 0);
                    note = L"저장했어요. 다음 로그인부터는 저절로 켜지지 않아요.";
                } else {
                    note = rc_text(rc);
                    CheckDlgButton(h, IDC_AUTOSTART, BST_CHECKED);
                }
            }
            if (guard_running())
                signal_guard(EV_RELOAD);
            else
                start_guard();
            update_status(h, note);
            return TRUE;
        }
        case IDC_STOP:
            if (guard_running()) {
                stop_guard_wait(2000);
                update_status(h, L"껐어요. 다음 로그인 때 다시 켜져요 (저절로 켜기가 켜져 있으면).");
            } else {
                start_guard();
                update_status(h, guard_running() ? L"켰어요." : L"켜지 못했어요.");
            }
            return TRUE;
        case IDC_UNINSTALL:
            if (MessageBoxW(h, L"끄고, 저절로 켜기·시작 메뉴·설치 폴더·설정을 모두 지울까요?", APP_TITLE, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return TRUE;
            if (is_installed() || reg_get(L"Installed", 0)) {
                DWORD rc = elevate(h, L"--uninstall");
                if (rc != RC_OK) {
                    update_status(h, rc_text(rc));
                    return TRUE;
                }
            } else {
                stop_guard_wait(2000);
            }
            RegDeleteTreeW(HKEY_CURRENT_USER, REG_KEY);
            MessageBoxW(h, L"모두 지웠어요. 받은 exe 파일이 남아 있으면 직접 지워 주세요.", APP_TITLE, MB_OK | MB_ICONINFORMATION);
            EndDialog(h, 0);
            return TRUE;
        case IDCANCEL:
            EndDialog(h, 0);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

// ---------- 시작 ----------

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR cmdline, int show) {
    (void)prev;
    (void)cmdline;
    (void)show;
    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    const wchar_t *a1 = argc > 1 ? argv[1] : L"";

    if (wcscmp(a1, L"--run") == 0) return run_guard();
    if (wcscmp(a1, L"--status") == 0) return guard_running() ? 0 : 1; // 0 = 돌고 있어요
    if (wcscmp(a1, L"--stop") == 0) {
        stop_guard_wait(3000);
        return guard_running() ? 1 : 0;
    }
    // 관리자 단계는 관리자 권한일 때만 (일반 권한으로 부르면 아무것도 하지 않아요)
    if (wcscmp(a1, L"--install") == 0) return is_elevated() ? do_install(argc > 2 ? argv[2] : NULL) : RC_BAD_ARGS;
    if (wcscmp(a1, L"--remove-task") == 0) return is_elevated() ? do_remove_task() : RC_BAD_ARGS;
    if (wcscmp(a1, L"--uninstall") == 0) return is_elevated() ? do_uninstall() : RC_BAD_ARGS;

    INITCOMMONCONTROLSEX icc = {sizeof icc, ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    DialogBoxParamW(inst, MAKEINTRESOURCEW(IDD_MAIN), NULL, dlg_proc, 0);
    return 0;
}
