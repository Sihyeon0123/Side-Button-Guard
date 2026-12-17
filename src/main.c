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
//   --verify-update M E [공개 키]  update.txt(M)의 서명·해시·버전이 exe(E)와 맞는지만 봐요 (시험용, 설치하지 않아요)
//
// 자동 업데이트: 설치된 막기 프로그램이 하루에 한 번 github.com 의 이 저장소 최신 릴리스에서 update.txt 를 받아요.
//   서명(ECDSA P-256, 공개 키는 signkey.h)·exe 의 SHA-256·파일 버전이 모두 맞고 지금보다 높은 버전일 때만
//   관리자만 고칠 수 있는 설치 폴더에 받아 바꿔 넣고 다시 켜요. 마우스 훅과는 다른 스레드에서 해요.
//
// 설정은 HKCU\Software\Side-Button-Guard 에 숫자로만 (BackMs, ForwardMs, LeftMs, RightMs, Installed, Elevated, Blocked,
//   AutoUpdate, UpdateChecked, UpdateResult, UpdateVersion)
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
#include <bcrypt.h>
#include <commctrl.h>
#include <objbase.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <stdio.h>
#include <wchar.h>
#include <winhttp.h>

#include "debounce.h"
#include "manifest.h"
#include "resource.h"
#include "signkey.h"

#define APP_VERSION L"1.0.6"
#define APP_TITLE L"Side Button Guard"
#define APP_DIR L"Side-Button-Guard"
#define EXE_NAME L"Side-Button-Guard.exe"
#define TASK_NAME L"Side-Button-Guard"
#define LINK_NAME L"Side Button Guard.lnk"
#define REG_KEY L"Software\\Side-Button-Guard"
#define MUTEX_NAME L"Local\\SideButtonGuard.Running"
#define EV_QUIT L"Local\\SideButtonGuard.Quit"
#define EV_RELOAD L"Local\\SideButtonGuard.Reload"
#define EV_UPDATE L"Local\\SideButtonGuard.Update"
// 자동 업데이트를 받는 곳 (이 저장소의 GitHub 릴리스, HTTPS 만)
#define UPDATE_HOST L"github.com"
#define UPDATE_REPO L"/Sihyeon0123/Side-Button-Guard"
// GitHub 에서 받지 못하면 Aurora 앱 보관함의 공개 업데이트로 받아요. 주소는 빌드할 때 넣어요 (Actions 의 AURORA_URL 시크릿).
// 비어 있으면 GitHub 만 써요. 어디서 받든 서명·SHA-256·파일 버전을 똑같이 확인해요
#ifndef SBG_AURORA_HOST
#define SBG_AURORA_HOST L""
#endif
#define AURORA_LATEST L"/api/apps/appstore/public/latest?package=side-button-guard"
#define AURORA_DL_PREFIX "/api/apps/appstore/public/download?t="

#define DEFAULT_BACK_MS 200
#define DEFAULT_FWD_MS 0
#define DEFAULT_CLICK_MS 0 // 왼쪽·오른쪽 클릭은 처음에 막지 않아요 (게임의 빠른 연타를 막으면 안 돼요)
#define MAX_MS 1000
#define MAX_CLICK_MS 80 // 클릭은 빠른 더블클릭(보통 100ms 넘음)을 막지 않게 짧게만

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
static DWORD clamp_click(DWORD v) { return v > MAX_CLICK_MS ? MAX_CLICK_MS : v; }

// 막는 버튼: 0 뒤로가기(XBUTTON1) · 1 앞으로가기(XBUTTON2) · 2 왼쪽 클릭 · 3 오른쪽 클릭
#define BTN_COUNT 4
static const wchar_t *const BTN_REG[BTN_COUNT] = {L"BackMs", L"ForwardMs", L"LeftMs", L"RightMs"};
static const DWORD BTN_DEF[BTN_COUNT] = {DEFAULT_BACK_MS, DEFAULT_FWD_MS, DEFAULT_CLICK_MS, DEFAULT_CLICK_MS};
static DWORD btn_ms(int i) {
    DWORD v = reg_get(BTN_REG[i], BTN_DEF[i]);
    return i >= 2 ? clamp_click(v) : clamp_ms(v);
}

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

static volatile LONG g_ms[BTN_COUNT] = {DEFAULT_BACK_MS, DEFAULT_FWD_MS, DEFAULT_CLICK_MS, DEFAULT_CLICK_MS};
static sbg_btn g_btn[BTN_COUNT];
static volatile LONG g_blocked;
static HHOOK g_hook;

static void load_settings(void) {
    for (int i = 0; i < BTN_COUNT; i++) InterlockedExchange(&g_ms[i], (LONG)btn_ms(i));
}

// 마우스 메시지 → 버튼 번호 (막지 않는 메시지는 -1). down 에 누름인지 알려 줘요
static int btn_of(WPARAM wp, const MSLLHOOKSTRUCT *m, BOOL *down) {
    switch (wp) {
    case WM_XBUTTONDOWN:
    case WM_XBUTTONUP: {
        WORD which = HIWORD(m->mouseData);
        if (which != XBUTTON1 && which != XBUTTON2) return -1;
        *down = wp == WM_XBUTTONDOWN;
        return which == XBUTTON1 ? 0 : 1;
    }
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
        *down = wp == WM_LBUTTONDOWN;
        return 2;
    case WM_RBUTTONDOWN:
    case WM_RBUTTONUP:
        *down = wp == WM_RBUTTONDOWN;
        return 3;
    }
    return -1;
}

// 마우스 입력마다 불려요. 빨리 돌아가야 해요 (오래 걸리면 윈도우가 훅을 몰래 떼어 버려요)
//   누름을 버리기만 해요 — 입력을 새로 만들어 보내지(SendInput) 않고, 다른 프로그램을 들여다보지 않아요
static LRESULT CALLBACK mouse_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && wp != WM_MOUSEMOVE) {
        const MSLLHOOKSTRUCT *m = (const MSLLHOOKSTRUCT *)lp;
        BOOL down = FALSE;
        int i = btn_of(wp, m, &down);
        // 다른 프로그램이 만들어 낸 입력은 건드리지 않아요. 막지 않는 버튼(0ms)은 기록만 해요
        if (i >= 0 && !(m->flags & LLMHF_INJECTED)) {
            uint32_t now = m->time ? m->time : GetTickCount();
            BOOL drop = down ? sbg_down(&g_btn[i], now, (uint32_t)g_ms[i]) : sbg_up(&g_btn[i], now);
            if (drop) {
                if (down) InterlockedIncrement(&g_blocked);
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

#define WM_GUARD_SWAP (WM_APP + 10)
static void update_start(BOOL forced);
static void note_updated(HWND h);
static void note_remove(HWND h);
static void update_swap(void);
static void update_cleanup(void);

static LRESULT CALLBACK guard_wnd(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_TIMER:
        if (wp == 1) save_count();
        if (wp == 2) hook_on(); // 혹시 윈도우가 떼어 냈을 때를 대비해 10분마다 다시 걸어요
        if (wp == 4) note_remove(h); // 업데이트 알림을 잠깐 보여 준 뒤 치워요
        if (wp == 3) {          // 켜고 3분 뒤 한 번, 그다음은 하루에 한 번 새 버전을 확인해요
            SetTimer(h, 3, 24 * 60 * 60 * 1000, NULL);
            update_cleanup();
            update_start(FALSE);
        }
        return 0;
    case WM_GUARD_SWAP:
        update_swap();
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

static HANDLE g_mtx;
static HWND g_guard_wnd;

static int run_guard(void) {
    SECURITY_ATTRIBUTES sa;
    SECURITY_ATTRIBUTES *psa = make_sa(&sa) ? &sa : NULL;
    // 업데이트로 다시 켜질 때는 예전 프로세스가 막 끝나는 중일 수 있어서 잠깐 기다려 봐요
    for (int i = 0; i < 20; i++) {
        g_mtx = CreateMutexW(psa, FALSE, MUTEX_NAME);
        if (g_mtx && GetLastError() != ERROR_ALREADY_EXISTS) break;
        if (g_mtx) CloseHandle(g_mtx);
        g_mtx = NULL;
        if (!wcsstr(GetCommandLineW(), L"--after-update")) return 0; // 이미 돌고 있어요
        Sleep(250);
    }
    if (!g_mtx) return 0;
    HANDLE ev[3];
    ev[0] = CreateEventW(psa, FALSE, FALSE, EV_QUIT);
    ev[1] = CreateEventW(psa, FALSE, FALSE, EV_RELOAD);
    ev[2] = CreateEventW(psa, FALSE, FALSE, EV_UPDATE);
    if (!ev[0] || !ev[1] || !ev[2]) return 2;

    load_settings();
    SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    no_throttle();
    reg_set(L"Elevated", is_elevated() ? 1 : 0);
    reg_set(L"UpdateStage", 0); // 예전 것이 받다가 멈췄어도 막대가 남지 않게

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = guard_wnd;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SideButtonGuardWnd";
    RegisterClassW(&wc);
    // 보이지 않는 창: 절전에서 깨어남·로그아웃 알림을 받으려고만 있어요
    HWND h = CreateWindowExW(0, wc.lpszClassName, APP_TITLE, WS_POPUP, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    g_guard_wnd = h;
    SetTimer(h, 1, 30 * 1000, NULL);
    SetTimer(h, 2, 10 * 60 * 1000, NULL);
    SetTimer(h, 3, 3 * 60 * 1000, NULL);
    hook_on();
    if (!g_hook) return 3;
    if (wcsstr(GetCommandLineW(), L"--after-update")) note_updated(h); // 저절로 업데이트한 뒤 다시 켜졌어요

    for (;;) {
        DWORD r = MsgWaitForMultipleObjectsEx(3, ev, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (r == WAIT_OBJECT_0) break;
        if (r == WAIT_OBJECT_0 + 1) {
            load_settings();
            continue;
        }
        if (r == WAIT_OBJECT_0 + 2) { // 설정 창의 "업데이트 확인"
            update_start(TRUE);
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
    note_remove(h);
    if (g_hook) UnhookWindowsHookEx(g_hook);
    save_count();
    CloseHandle(g_mtx);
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
// 클릭은 스위치 떨림(보통 수십 ms)만 막게 짧은 시간만 골라요
static const DWORD CLICK_CHOICES[] = {0, 20, 30, 40, 50, 60, 80};
#define CLICK_COUNT (sizeof CLICK_CHOICES / sizeof CLICK_CHOICES[0])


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

// ---------- 자동 업데이트 ----------

enum { UPD_NONE, UPD_LATEST, UPD_UPDATED, UPD_NET, UPD_BAD, UPD_NOKEY, UPD_NOTINST, UPD_WRITE, UPD_READY, UPD_NOTFOUND };

static BOOL sha256(const BYTE *d, DWORD n, BYTE out[32]) {
    BCRYPT_ALG_HANDLE a;
    BCRYPT_HASH_HANDLE hh;
    BOOL ok = FALSE;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, NULL, 0))) return FALSE;
    if (BCRYPT_SUCCESS(BCryptCreateHash(a, &hh, NULL, 0, NULL, 0, 0))) {
        ok = BCRYPT_SUCCESS(BCryptHashData(hh, (PUCHAR)d, n, 0)) && BCRYPT_SUCCESS(BCryptFinishHash(hh, out, 32, 0));
        BCryptDestroyHash(hh);
    }
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}

// ECDSA P-256: pub = X‖Y, sig = r‖s (윈도우에 들어 있는 CNG 로 확인해요)
static BOOL ecdsa_ok(const BYTE pub[64], const BYTE hash[32], const BYTE sig[64]) {
    BYTE blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    BCRYPT_ECCKEY_BLOB *b = (BCRYPT_ECCKEY_BLOB *)blob;
    b->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    b->cbKey = 32;
    memcpy(blob + sizeof *b, pub, 64);
    BCRYPT_ALG_HANDLE a;
    BCRYPT_KEY_HANDLE k;
    BOOL ok = FALSE;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&a, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0))) return FALSE;
    if (BCRYPT_SUCCESS(BCryptImportKeyPair(a, NULL, BCRYPT_ECCPUBLIC_BLOB, &k, blob, sizeof blob, 0))) {
        ok = BCRYPT_SUCCESS(BCryptVerifySignature(k, NULL, (PUCHAR)hash, 32, (PUCHAR)sig, 64, 0));
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}

// signkey.h 의 공개 키 (비어 있으면 FALSE — 자동 업데이트를 하지 않아요)
static BOOL sign_pub(const char *hex, BYTE out[64]) { return hex && sbg_unhex(hex, strlen(hex), out, 64); }

// update.txt 의 서명이 맞는지 (exe 를 받기 전에 먼저 봐요)
static BOOL manifest_ok(const char *buf, size_t len, const BYTE pub[64], sbg_manifest *m) {
    BYTE h[32];
    return sbg_parse_manifest(buf, len, m) && sha256((const BYTE *)buf, (DWORD)m->signed_len, h) && ecdsa_ok(pub, h, m->sig);
}

// 받는 동안 진행률을 적어요 (설정 창이 막대로 보여 줘요). 단계 << 8 | 퍼센트
enum { STAGE_IDLE, STAGE_CHECK, STAGE_DOWNLOAD, STAGE_INSTALL };
static void set_stage(DWORD stage, DWORD pct) {
    static DWORD last = 0xFFFFFFFF;
    DWORD v = stage << 8 | (pct > 100 ? 100 : pct);
    if (v != last) {
        last = v;
        reg_set(L"UpdateStage", v);
    }
}

// https://<host><path> 를 받아요 (인증서 확인은 윈도우가, 다른 호스트로 넘겨주는 것도 HTTPS 만 따라가요).
// 404 면 *code 에 적어요 (비공개 저장소·없는 파일을 인터넷 문제와 나눠 보려고). prog 면 진행률을 적어요
static BYTE *http_get(const wchar_t *host, const wchar_t *path, DWORD max, DWORD *out_len, DWORD *out_code, BOOL prog) {
    BYTE *buf = NULL;
    DWORD len = 0;
    BOOL ok = FALSE;
    HINTERNET s = WinHttpOpen(L"Side-Button-Guard/" APP_VERSION, 4 /* WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY */, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) s = WinHttpOpen(L"Side-Button-Guard/" APP_VERSION, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return NULL;
    WinHttpSetTimeouts(s, 15000, 15000, 20000, 30000);
    DWORD proto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | 0x00002000 /* TLS 1.3 */;
    if (!WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &proto, sizeof proto)) {
        proto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &proto, sizeof proto);
    }
    HINTERNET c = WinHttpConnect(s, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : NULL;
    if (r) {
        DWORD pol = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
        WinHttpSetOption(r, WINHTTP_OPTION_REDIRECT_POLICY, &pol, sizeof pol);
    }
    if (r && WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) && WinHttpReceiveResponse(r, NULL)) {
        DWORD code = 0, sz = sizeof code, total = 0;
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
        if (out_code) *out_code = code;
        sz = sizeof total;
        if (!WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &total, &sz, WINHTTP_NO_HEADER_INDEX)) total = 0;
        if (code == 200 && (buf = HeapAlloc(GetProcessHeap(), 0, max + 1))) {
            ok = TRUE;
            for (;;) {
                DWORD got = 0;
                if (len >= max) { // 너무 커요
                    BYTE probe;
                    if (WinHttpReadData(r, &probe, 1, &got) && got) ok = FALSE;
                    break;
                }
                if (!WinHttpReadData(r, buf + len, max - len, &got)) {
                    ok = FALSE;
                    break;
                }
                if (!got) break;
                len += got;
                if (prog && total) set_stage(STAGE_DOWNLOAD, (DWORD)((ULONGLONG)len * 100 / total));
            }
        }
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    if (!ok) {
        if (buf) HeapFree(GetProcessHeap(), 0, buf);
        return NULL;
    }
    buf[len] = 0;
    *out_len = len;
    return buf;
}

static void update_paths(wchar_t *dir, wchar_t *exe, wchar_t *neu, wchar_t *old) {
    install_dir(dir, MAX_PATH);
    installed_exe(exe, MAX_PATH);
    swprintf(neu, MAX_PATH, L"%ls\\update.new", dir);
    swprintf(old, MAX_PATH, L"%ls\\Side-Button-Guard.old", dir);
}

static DWORD unix_now(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULONGLONG t = ((ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime) / 10000000ULL;
    return (DWORD)(t - 11644473600ULL);
}

static DWORD pack_ver(ULONGLONG v) { return (DWORD)((v >> 48) << 16 | ((v >> 32) & 0xFF) << 8 | ((v >> 16) & 0xFF)); }

// 서명된 업데이트 정보를 받아요. GitHub 릴리스가 먼저, 안 되면 Aurora 앱 보관함.
// 서명이 맞는 것만 받아들이고, exe 를 받을 곳(host·path)도 함께 정해요
// only: 0 둘 다, 1 GitHub 만, 2 Aurora 만 (--update-probe 시험용)
static DWORD fetch_manifest(const BYTE pub[64], sbg_manifest *m, const wchar_t **host, wchar_t *path, size_t cap, int only) {
    DWORD ml = 0, code = 0, res = UPD_NET;
    char *man = only == 2 ? NULL : (char *)http_get(UPDATE_HOST, UPDATE_REPO L"/releases/latest/download/update.txt", 4096, &ml, &code, FALSE);
    if (man) {
        BOOL good = manifest_ok(man, ml, pub, m);
        HeapFree(GetProcessHeap(), 0, man);
        if (good) {
            *host = UPDATE_HOST;
            swprintf(path, cap, UPDATE_REPO L"/releases/download/v%hs/Side-Button-Guard.exe", m->version);
            return 0;
        }
        res = UPD_BAD;
    } else if (code == 404) {
        res = UPD_NOTFOUND;
    }
    if (!SBG_AURORA_HOST[0] || only == 1) return res;
    DWORD jl = 0;
    char *js = (char *)http_get(SBG_AURORA_HOST, AURORA_LATEST, 64 * 1024, &jl, NULL, FALSE);
    if (!js) return res;
    char mtext[4097], dl[512];
    int n = sbg_json_str(js, jl, "manifest", mtext, sizeof mtext), dn = sbg_json_str(js, jl, "download", dl, sizeof dl);
    HeapFree(GetProcessHeap(), 0, js);
    if (n <= 0 || dn <= 0) return res == UPD_NET ? UPD_NOTFOUND : res;
    // 받을 주소는 정해진 모양만 (다른 경로·호스트로 가지 않게)
    size_t pl = sizeof AURORA_DL_PREFIX - 1;
    if ((size_t)dn <= pl || strncmp(dl, AURORA_DL_PREFIX, pl) != 0) return UPD_BAD;
    for (int i = (int)pl; i < dn; i++)
        if (!strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789%-_.~", dl[i])) return UPD_BAD;
    if (!manifest_ok(mtext, (size_t)n, pub, m)) return UPD_BAD;
    *host = SBG_AURORA_HOST;
    swprintf(path, cap, L"%hs", dl);
    return 0;
}

// 한 번 확인하고, 새 버전이면 설치 폴더에 update.new 를 만들어 둬요 (바꿔 넣기는 막기 창의 스레드에서)
static DWORD update_once(void) {
    BYTE pub[64];
    if (!sign_pub(SBG_SIGN_PUB, pub)) return UPD_NOKEY;
    wchar_t self[MAX_PATH], dir[MAX_PATH], exe[MAX_PATH], neu[MAX_PATH], old[MAX_PATH];
    update_paths(dir, exe, neu, old);
    if (!self_path(self, MAX_PATH) || _wcsicmp(self, exe) != 0) return UPD_NOTINST; // 설치된 exe 만 스스로 바꿔요
    set_stage(STAGE_CHECK, 0);
    sbg_manifest m;
    const wchar_t *host = NULL;
    wchar_t path[600];
    DWORD res = fetch_manifest(pub, &m, &host, path, 600, 0);
    if (res) return res;
    if (m.ver <= file_version(self)) return UPD_LATEST; // 같거나 낮은 버전은 받지 않아요 (예전 서명 파일을 다시 내밀어도 되돌아가지 않게)
    reg_set(L"UpdateVersion", pack_ver(m.ver)); // 진행 막대에 "1.0.5 받는 중" 으로 보여 주려고
    set_stage(STAGE_DOWNLOAD, 0);
    DWORD el = 0;
    BYTE *bin = http_get(host, path, 16 * 1024 * 1024, &el, NULL, TRUE);
    if (!bin) return UPD_NET;
    set_stage(STAGE_INSTALL, 100);
    BYTE h[32];
    res = UPD_BAD;
    if (sha256(bin, el, h) && memcmp(h, m.sha256, 32) == 0) {
        // 관리자만 쓸 수 있는 설치 폴더에 써요 (쓴 뒤 바꿔치기되지 않게)
        HANDLE f = CreateFileW(neu, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wrote = 0;
        res = UPD_WRITE;
        if (f != INVALID_HANDLE_VALUE) {
            BOOL w = WriteFile(f, bin, el, &wrote, NULL) && wrote == el;
            CloseHandle(f);
            if (w && file_version(neu) == m.ver) { // 파일 속 버전도 서명한 버전과 같아야 해요
                res = UPD_READY;
            } else {
                DeleteFileW(neu);
                res = w ? UPD_BAD : UPD_WRITE;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, bin);
    return res;
}

static volatile LONG g_upd_busy;

static DWORD WINAPI update_worker(LPVOID p) {
    (void)p;
    DWORD r = update_once();
    if (r == UPD_READY) {
        PostMessageW(g_guard_wnd, WM_GUARD_SWAP, 0, 0); // 결과는 바꿔 넣은 뒤에 적어요
    } else {
        set_stage(STAGE_IDLE, 0);
        reg_set(L"UpdateResult", r);
        reg_set(L"UpdateChecked", unix_now());
    }
    InterlockedExchange(&g_upd_busy, 0);
    return 0;
}

// forced: 설정 창의 "업데이트 확인" (저절로 업데이트를 꺼 둬도 확인해요)
static void update_start(BOOL forced) {
    if (!forced && !reg_get(L"AutoUpdate", 1)) return;
    if (InterlockedCompareExchange(&g_upd_busy, 1, 0) != 0) return;
    HANDLE t = CreateThread(NULL, 0, update_worker, NULL, 0, NULL);
    if (t)
        CloseHandle(t);
    else
        InterlockedExchange(&g_upd_busy, 0);
}

// 예전 exe 를 치워요 (바꿔 넣은 뒤 새로 켜진 쪽에서)
static void update_cleanup(void) {
    wchar_t dir[MAX_PATH], exe[MAX_PATH], neu[MAX_PATH], old[MAX_PATH];
    update_paths(dir, exe, neu, old);
    DeleteFileW(old);
}

static void update_result(DWORD r) {
    set_stage(STAGE_IDLE, 0);
    reg_set(L"UpdateResult", r);
    reg_set(L"UpdateChecked", unix_now());
}

// 막기 창의 스레드에서: 돌고 있는 exe 를 .old 로 이름만 바꾸고(돌고 있어도 돼요) 새 exe 를 그 자리에 둔 뒤 새것으로 다시 켜요
static void update_swap(void) {
    wchar_t dir[MAX_PATH], exe[MAX_PATH], neu[MAX_PATH], old[MAX_PATH], cmd[MAX_PATH + 40];
    update_paths(dir, exe, neu, old);
    if (!file_exists(neu)) return;
    DeleteFileW(old);
    if (!MoveFileExW(exe, old, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(neu);
        update_result(UPD_WRITE);
        return;
    }
    if (!MoveFileExW(neu, exe, 0)) {
        MoveFileExW(old, exe, 0); // 되돌려요
        DeleteFileW(neu);
        update_result(UPD_WRITE);
        return;
    }
    update_result(UPD_UPDATED);
    if (g_hook) UnhookWindowsHookEx(g_hook);
    g_hook = NULL;
    save_count();
    CloseHandle(g_mtx); // 새것이 이 이름을 잡을 수 있게
    g_mtx = NULL;
    swprintf(cmd, MAX_PATH + 40, L"\"%ls\" --run --after-update", exe);
    STARTUPINFOW si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else { // 그래도 안 되면 작업 스케줄러로 켜 봐요
        wchar_t args[128];
        swprintf(args, 128, L"/Run /TN \"%ls\"", TASK_NAME);
        schtasks(args);
    }
    ExitProcess(0);
}

// ---------- 백그라운드에서 업데이트했을 때 작은 알림 ----------
// 설정 창이 열려 있으면 그 창이 알려 주니까 띄우지 않아요. 알림 영역 아이콘은 알림을 띄우는 15초 동안만 두고 치워요
//   (평소에는 아이콘이 없어요). 전체 화면 게임 중에는 윈도우가 알림을 조용히 넘겨요

static BOOL CALLBACK find_settings(HWND w, LPARAM lp) {
    wchar_t cls[16], title[64];
    if (GetClassNameW(w, cls, 16) && wcscmp(cls, L"#32770") == 0 && GetWindowTextW(w, title, 64) && wcsncmp(title, APP_TITLE L" ", wcslen(APP_TITLE) + 1) == 0) {
        *(BOOL *)lp = TRUE;
        return FALSE;
    }
    return TRUE;
}

static BOOL g_note_on;

static void note_updated(HWND h) {
    if (reg_get(L"UpdateResult", UPD_NONE) != UPD_UPDATED) return;
    BOOL open = FALSE;
    EnumWindows(find_settings, (LPARAM)&open);
    if (open) return;
    NOTIFYICONDATAW n = {0};
    n.cbSize = sizeof n;
    n.hWnd = h;
    n.uID = 1;
    n.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
    n.hIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    wcscpy(n.szTip, APP_TITLE);
    wcscpy(n.szInfoTitle, APP_TITLE);
    swprintf(n.szInfo, sizeof n.szInfo / sizeof n.szInfo[0], L"%ls 로 업데이트했어요. 설정은 그대로예요.", APP_VERSION);
    n.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
    if (Shell_NotifyIconW(NIM_ADD, &n)) {
        g_note_on = TRUE;
        SetTimer(h, 4, 15 * 1000, NULL);
    }
    if (n.hIcon) DestroyIcon(n.hIcon);
}

static void note_remove(HWND h) {
    KillTimer(h, 4);
    if (!g_note_on) return;
    NOTIFYICONDATAW n = {0};
    n.cbSize = sizeof n;
    n.hWnd = h;
    n.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &n);
    g_note_on = FALSE;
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

static void fill_combo(HWND c, DWORD cur, BOOL click) {
    const DWORD *ch = click ? CLICK_CHOICES : MS_CHOICES;
    size_t n = click ? CLICK_COUNT : MS_COUNT;
    int sel = -1;
    for (size_t i = 0; i < n; i++) {
        wchar_t t[32];
        if (ch[i] == 0)
            wcscpy(t, L"막지 않기");
        else
            swprintf(t, 32, L"%lu ms", (unsigned long)ch[i]);
        SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)t);
        if (ch[i] == cur) sel = (int)i;
    }
    if (sel < 0) { // 목록에 없는 값 (직접 고친 레지스트리)도 보여 줘요
        wchar_t t[32];
        swprintf(t, 32, L"%lu ms", (unsigned long)cur);
        sel = (int)SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)t);
        SendMessageW(c, CB_SETITEMDATA, sel, cur);
    }
    for (size_t i = 0; i < n; i++) SendMessageW(c, CB_SETITEMDATA, i, ch[i]);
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

// --update-probe [github|aurora]: 서명된 업데이트 정보를 받아 확인만 해요 (설치하지 않아요, 시험용)
//   0 받고 서명이 맞음 · 30+결과 (33 인터넷, 34 서명, 39 파일 없음) · 24 공개 키 없음 · 25 Aurora 주소 없이 만든 빌드
static int probe_cli(int argc, wchar_t **argv) {
    BYTE pub[64];
    if (!sign_pub(SBG_SIGN_PUB, pub)) return 24;
    int only = argc > 2 && wcscmp(argv[2], L"github") == 0 ? 1 : argc > 2 && wcscmp(argv[2], L"aurora") == 0 ? 2 : 0;
    if (only == 2 && !SBG_AURORA_HOST[0]) return 25;
    sbg_manifest m;
    const wchar_t *host = NULL;
    wchar_t path[600];
    DWORD r = fetch_manifest(pub, &m, &host, path, 600, only);
    return r ? 30 + (int)r : 0;
}

// --verify-update <update.txt> <exe> [공개 키 128자]: 서명·해시·파일 버전만 봐요 (설치하지 않아요, 시험용)
//   0 맞음 · 20 파일을 못 읽음 · 21 서명·모양이 틀림 · 22 exe 해시가 다름 · 23 파일 버전이 다름 · 24 공개 키 없음
static BYTE *read_all(const wchar_t *path, DWORD max, DWORD *len) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(f, NULL), got = 0;
    BYTE *b = sz <= max ? HeapAlloc(GetProcessHeap(), 0, sz + 1) : NULL;
    if (b && !(ReadFile(f, b, sz, &got, NULL) && got == sz)) {
        HeapFree(GetProcessHeap(), 0, b);
        b = NULL;
    }
    CloseHandle(f);
    if (b) {
        b[sz] = 0;
        *len = sz;
    }
    return b;
}

static int verify_cli(int argc, wchar_t **argv) {
    BYTE pub[64];
    char hex[200] = "";
    if (argc > 4) WideCharToMultiByte(CP_ACP, 0, argv[4], -1, hex, sizeof hex, NULL, NULL);
    if (!sign_pub(argc > 4 ? hex : SBG_SIGN_PUB, pub)) return 24;
    if (argc < 4) return 20;
    DWORD ml = 0, el = 0;
    BYTE *man = read_all(argv[2], 4096, &ml), *bin = read_all(argv[3], 16 * 1024 * 1024, &el);
    int rc = 0;
    sbg_manifest m;
    BYTE h[32];
    if (!man || !bin)
        rc = 20;
    else if (!manifest_ok((const char *)man, ml, pub, &m))
        rc = 21;
    else if (!sha256(bin, el, h) || memcmp(h, m.sha256, 32) != 0)
        rc = 22;
    else if (file_version(argv[3]) != m.ver)
        rc = 23;
    if (man) HeapFree(GetProcessHeap(), 0, man);
    if (bin) HeapFree(GetProcessHeap(), 0, bin);
    return rc;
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
#define BTN_DOWN 4
#define BTN_INJECTED 8
static const int LAMP_ID[BTN_COUNT] = {IDC_BACK_LAMP, IDC_FWD_LAMP, IDC_LEFT_LAMP, IDC_RIGHT_LAMP};
static const int HIT_ID[BTN_COUNT] = {IDC_BACK_HIT, IDC_FWD_HIT, IDC_LEFT_HIT, IDC_RIGHT_HIT};
static const int COMBO_ID[BTN_COUNT] = {IDC_BACK, IDC_FWD, IDC_LEFT, IDC_RIGHT};
static ULONGLONG g_upd_from, g_upd_to; // 저절로 업데이트할 때 (설치된 버전 → 이 exe 의 버전)
enum { LAMP_OFF, LAMP_PASS, LAMP_DROP, LAMP_OTHER };

static HWND g_dlg;
static HHOOK g_lamp_hook, g_key_hook;
static sbg_btn g_pv[BTN_COUNT]; // 버튼 번호는 막기와 같아요 (BTN_REG)
static int g_lamp[BTN_COUNT];
static unsigned g_hits[BTN_COUNT], g_drops[BTN_COUNT];

static LRESULT CALLBACK lamp_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && g_dlg && wp != WM_MOUSEMOVE) {
        const MSLLHOOKSTRUCT *m = (const MSLLHOOKSTRUCT *)lp;
        BOOL down = FALSE;
        int i = btn_of(wp, m, &down);
        if (i >= 0)
            PostMessageW(g_dlg, WM_SBG_BTN, (WPARAM)i | (down ? BTN_DOWN : 0) | ((m->flags & LLMHF_INJECTED) ? BTN_INJECTED : 0), (LPARAM)(m->time ? m->time : GetTickCount()));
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
    InvalidateRect(GetDlgItem(h, LAMP_ID[i]), NULL, TRUE);
}

static void show_hits(HWND h, int i) {
    wchar_t t[64];
    if (g_drops[i])
        swprintf(t, 64, L"%u번 · 막음 %u", g_hits[i], g_drops[i]);
    else
        swprintf(t, 64, L"%u번", g_hits[i]);
    SetDlgItemTextW(h, HIT_ID[i], t);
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
    int i = (int)(wp & 3);
    uint32_t now = (uint32_t)lp;
    if (wp & BTN_INJECTED) { // 막기도 이런 누름은 건드리지 않아요 (mouse_proc)
        lamp_other(h, i, (wp & BTN_DOWN) != 0,
                   L"파랑: 다른 프로그램(G Hub 매크로 등)이 만든 누름이에요. 이런 누름은 막지 않아요. G Hub 에서 이 버튼의 매크로를 꺼 주세요.");
        return;
    }
    if (wp & BTN_DOWN) {
        DWORD ms = combo_ms(GetDlgItem(h, COMBO_ID[i]));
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

// 램프는 원을 직접 그려요. GDI 의 Ellipse 는 가장자리가 계단처럼 깨져서, 한 칸을 4×4 로 나눠 원이 덮는 만큼
// 섞어 칠해요 (매끈한 가장자리). 켜지면 둘레에 옅은 빛(25%)을 두르고, 화면 배율을 따라 커져요.
static COLORREF mix(COLORREF a, COLORREF b, float t) {
    return RGB((int)(GetRValue(a) + (GetRValue(b) - GetRValue(a)) * t + 0.5f), (int)(GetGValue(a) + (GetGValue(b) - GetGValue(a)) * t + 0.5f),
               (int)(GetBValue(a) + (GetBValue(b) - GetBValue(a)) * t + 0.5f));
}

static float cover(float px, float py, float cx, float cy, float r) {
    int in = 0;
    for (int sy = 0; sy < 4; sy++)
        for (int sx = 0; sx < 4; sx++) {
            float dx = px + (sx + 0.5f) / 4 - cx, dy = py + (sy + 0.5f) / 4 - cy;
            if (dx * dx + dy * dy <= r * r) in++;
        }
    return in / 16.0f;
}

static void draw_lamp(const DRAWITEMSTRUCT *d) {
    int id = (int)d->CtlID;
    int li = -1;
    for (int i = 0; i < BTN_COUNT; i++)
        if (LAMP_ID[i] == id) li = i;
    if (li < 0) return;
    int st = g_lamp[li];
    COLORREF fill = st == LAMP_PASS ? RGB(34, 197, 94) : st == LAMP_DROP ? RGB(239, 68, 68) : st == LAMP_OTHER ? RGB(59, 130, 246) : RGB(203, 213, 225);
    COLORREF bg = GetSysColor(COLOR_3DFACE);
    RECT r = d->rcItem;
    int w = r.right - r.left, h = r.bottom - r.top;
    if (w <= 0 || h <= 0) return;
    BITMAPINFO bi = {0};
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *px = NULL;
    HBITMAP bm = CreateDIBSection(d->hDC, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    if (!bm || !px) {
        if (bm) DeleteObject(bm);
        FillRect(d->hDC, &r, GetSysColorBrush(COLOR_3DFACE));
        return;
    }
    int n = w < h ? w : h;
    float cx = w / 2.0f, cy = h / 2.0f, rd = n * 0.27f, rh = n * 0.46f;
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) {
            COLORREF c = bg;
            if (st != LAMP_OFF) c = mix(c, fill, cover((float)x, (float)y, cx, cy, rh) * 0.25f);
            c = mix(c, fill, cover((float)x, (float)y, cx, cy, rd));
            px[y * w + x] = (DWORD)GetRValue(c) << 16 | (DWORD)GetGValue(c) << 8 | GetBValue(c);
        }
    HDC mem = CreateCompatibleDC(d->hDC);
    HGDIOBJ old = SelectObject(mem, bm);
    BitBlt(d->hDC, r.left, r.top, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteDC(mem);
    DeleteObject(bm);
}

// 자동 업데이트 줄: 마지막 확인 결과
static void show_upd_info(HWND h) {
    wchar_t t[200], ago[40], v[24];
    BYTE pub[64];
    DWORD r = reg_get(L"UpdateResult", UPD_NONE), at = reg_get(L"UpdateChecked", 0), now = unix_now(), pv = reg_get(L"UpdateVersion", 0);
    DWORD d = at && now > at ? now - at : 0;
    if (d < 60)
        wcscpy(ago, L"방금");
    else if (d < 3600)
        swprintf(ago, 40, L"%lu분 전", (unsigned long)(d / 60));
    else if (d < 86400)
        swprintf(ago, 40, L"%lu시간 전", (unsigned long)(d / 3600));
    else
        swprintf(ago, 40, L"%lu일 전", (unsigned long)(d / 86400));
    swprintf(v, 24, L"%lu.%lu.%lu", (unsigned long)(pv >> 16), (unsigned long)((pv >> 8) & 0xFF), (unsigned long)(pv & 0xFF));
    if (!sign_pub(SBG_SIGN_PUB, pub))
        wcscpy(t, L"이 빌드는 자동 업데이트를 하지 않아요 (서명 키가 없어요).");
    else if (!at || r == UPD_NONE)
        wcscpy(t, L"아직 새 버전을 확인하지 않았어요.");
    else if (r == UPD_LATEST)
        swprintf(t, 200, L"최신 버전이에요 · %ls 확인", ago);
    else if (r == UPD_UPDATED)
        swprintf(t, 200, L"%ls 로 업데이트했어요 · %ls", v, ago);
    else if (r == UPD_NET)
        swprintf(t, 200, L"새 버전을 확인하지 못했어요 (인터넷 연결) · %ls", ago);
    else if (r == UPD_NOTFOUND)
        swprintf(t, 200, L"업데이트 파일을 찾지 못했어요. 다음에 다시 확인해요 · %ls", ago);
    else if (r == UPD_BAD)
        swprintf(t, 200, L"받은 파일의 서명이 맞지 않아서 설치하지 않았어요 · %ls", ago);
    else if (r == UPD_WRITE)
        swprintf(t, 200, L"새 버전으로 바꿔 넣지 못했어요. 다음에 다시 해요 · %ls", ago);
    else if (r == UPD_NOTINST)
        wcscpy(t, L"설치된 프로그램에서만 스스로 업데이트해요.");
    else
        wcscpy(t, L"");
    SetDlgItemTextW(h, IDC_UPDINFO, t);
}

static DWORD g_upd_ticks, g_upd_seen;
static BOOL g_upd_asked;         // "업데이트 확인"을 눌러서 기다리는 중
static ULONGLONG g_upd_asked_at; // "업데이트 확인"을 누른 때

// 업데이트가 끝나면: 알리고, 이 설정 창을 새 버전으로 다시 열어요 (이 창은 예전 exe 로 떠 있어서)
static void upd_done(HWND h) {
    wchar_t t[160], inst[MAX_PATH], cmd[MAX_PATH + 4];
    DWORD pv = reg_get(L"UpdateVersion", 0);
    swprintf(t, 160, L"%lu.%lu.%lu 로 업데이트했어요. 설정 창을 새 버전으로 다시 열게요.", (unsigned long)(pv >> 16), (unsigned long)((pv >> 8) & 0xFF), (unsigned long)(pv & 0xFF));
    MessageBoxW(h, t, APP_TITLE, MB_OK | MB_ICONINFORMATION);
    if (installed_exe(inst, MAX_PATH) && file_exists(inst)) {
        swprintf(cmd, MAX_PATH + 4, L"\"%ls\"", inst);
        STARTUPINFOW si = {sizeof si};
        PROCESS_INFORMATION pi;
        if (CreateProcessW(inst, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            EndDialog(h, 0);
            return;
        }
    }
    show_upd_info(h);
}

// 진행률을 모르는 동안(확인 중)은 좌우로 흐르는 막대, 받는 중에는 채워지는 막대로 보여 줘요
static void bar_flow(HWND bar, BOOL flow) {
    LONG_PTR st = GetWindowLongPtrW(bar, GWL_STYLE);
    if (((st & PBS_MARQUEE) != 0) == flow) return;
    SetWindowLongPtrW(bar, GWL_STYLE, flow ? (st | PBS_MARQUEE) : (st & ~(LONG_PTR)PBS_MARQUEE));
    SendMessageW(bar, PBM_SETMARQUEE, flow, 30);
    if (!flow) SendMessageW(bar, PBM_SETRANGE32, 0, 100);
}

// 막기 프로그램이 확인·받기·바꿔 넣기를 하는 동안 막대로 보여 줘요 (0.3초마다)
static void upd_tick(HWND h) {
    HWND bar = GetDlgItem(h, IDC_UPDPROG);
    DWORD st = guard_running() ? reg_get(L"UpdateStage", 0) : 0, stage = st >> 8, pct = st & 0xFF;
    DWORD checked = reg_get(L"UpdateChecked", 0);
    if (checked != g_upd_seen) { // 결과가 새로 적혔어요
        if (g_upd_asked && GetTickCount64() - g_upd_asked_at < 1000) return; // 눌렀으면 흐르는 막대를 1초는 보여 줘요 (금방 끝나도 확인한 게 보이게)
        g_upd_seen = checked;
        g_upd_asked = FALSE;
        bar_flow(bar, FALSE);
        ShowWindow(bar, SW_HIDE);
        EnableWindow(GetDlgItem(h, IDC_CHECKUPD), TRUE);
        if (reg_get(L"UpdateResult", UPD_NONE) == UPD_UPDATED) {
            upd_done(h);
            return;
        }
        show_upd_info(h);
        return;
    }
    if (stage == STAGE_CHECK || stage == STAGE_DOWNLOAD || stage == STAGE_INSTALL) {
        wchar_t t[160];
        DWORD pv = reg_get(L"UpdateVersion", 0);
        g_upd_ticks = 0;
        if (stage == STAGE_CHECK)
            wcscpy(t, L"새 버전을 확인하고 있어요…");
        else if (stage == STAGE_DOWNLOAD)
            swprintf(t, 160, L"새 버전 %lu.%lu.%lu 을 받고 있어요… %lu%%", (unsigned long)(pv >> 16), (unsigned long)((pv >> 8) & 0xFF), (unsigned long)(pv & 0xFF), (unsigned long)pct);
        else
            wcscpy(t, L"서명을 확인하고 새 버전으로 바꿔 넣고 있어요…");
        SetDlgItemTextW(h, IDC_UPDINFO, t);
        bar_flow(bar, stage == STAGE_CHECK);
        if (stage != STAGE_CHECK) SendMessageW(bar, PBM_SETPOS, stage == STAGE_INSTALL ? 100 : pct, 0);
        ShowWindow(bar, SW_SHOW);
        EnableWindow(GetDlgItem(h, IDC_CHECKUPD), FALSE);
        return;
    }
    if (!g_upd_asked) { // 하는 일이 없어요
        bar_flow(bar, FALSE);
        ShowWindow(bar, SW_HIDE);
        return;
    }
    // 눌렀는데 아직 막기 프로그램이 시작하지 않았어요: 흐르는 막대를 그대로 둬요
    if (++g_upd_ticks > 200) { // 1분 동안 아무 일이 없어요
        g_upd_asked = FALSE;
        bar_flow(bar, FALSE);
        ShowWindow(bar, SW_HIDE);
        SetDlgItemTextW(h, IDC_UPDINFO, L"응답이 없어요. 잠시 뒤에 다시 해 주세요.");
        EnableWindow(GetDlgItem(h, IDC_CHECKUPD), TRUE);
    }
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
        SetDlgItemTextW(h, IDC_LEFT_LABEL, L"왼쪽 클릭");
        SetDlgItemTextW(h, IDC_RIGHT_LABEL, L"오른쪽 클릭");
        for (int i = 0; i < BTN_COUNT; i++) show_hits(h, i);
        SetDlgItemTextW(h, IDC_HELPTEXT, L"한 번 누르면 고른 시간 동안 다시 들어오는 누름을 무시해요. 사이드 버튼은 보통 200ms, 클릭이 두 번 눌릴 때는 30~50ms 면 막혀요. 버튼을 누르면 앞의 불이 켜져요 (초록 들어감 · 빨강 막음 · 파랑 막을 수 없는 누름).");
        SetDlgItemTextW(h, IDC_AUTOSTART, L"로그인할 때 저절로 켜기 (아이콘 없이 조용히, 관리자 권한 창에서도 막아요 · 처음 한 번 관리자 확인)");
        SetDlgItemTextW(h, IDC_AUTOUPD, L"새 버전이 나오면 저절로 업데이트 (서명을 확인해요)");
        SetDlgItemTextW(h, IDC_CHECKUPD, L"업데이트 확인");
        CheckDlgButton(h, IDC_AUTOUPD, reg_get(L"AutoUpdate", 1) ? BST_CHECKED : BST_UNCHECKED);
        show_upd_info(h);
        SendDlgItemMessageW(h, IDC_UPDPROG, PBM_SETRANGE32, 0, 100);
        ShowWindow(GetDlgItem(h, IDC_UPDPROG), SW_HIDE);
        g_upd_seen = reg_get(L"UpdateChecked", 0);
        SetTimer(h, 20, 300, NULL); // 저절로 업데이트가 이 창이 떠 있는 동안 일어나도 막대·알림을 보여 줘요
        SetDlgItemTextW(h, IDOK, L"저장하고 켜기");
        SetDlgItemTextW(h, IDC_UNINSTALL, L"지우기");
        SetDlgItemTextW(h, IDCANCEL, L"닫기");
        for (int i = 0; i < BTN_COUNT; i++) fill_combo(GetDlgItem(h, COMBO_ID[i]), btn_ms(i), i >= 2);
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
        if (wp >= 10 && wp < 10 + BTN_COUNT) {
            KillTimer(h, wp);
            set_lamp(h, (int)(wp - 10), LAMP_OFF);
        }
        if (wp == 20) upd_tick(h);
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
            for (int i = 0; i < BTN_COUNT; i++) reg_set(BTN_REG[i], i >= 2 ? clamp_click(combo_ms(GetDlgItem(h, COMBO_ID[i]))) : combo_ms(GetDlgItem(h, COMBO_ID[i])));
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
        case IDC_AUTOUPD:
            reg_set(L"AutoUpdate", IsDlgButtonChecked(h, IDC_AUTOUPD) == BST_CHECKED ? 1 : 0);
            return TRUE;
        case IDC_CHECKUPD: {
            BYTE pub[64];
            if (!sign_pub(SBG_SIGN_PUB, pub)) {
                show_upd_info(h);
            } else if (!is_installed() || !guard_running()) {
                SetDlgItemTextW(h, IDC_UPDINFO, L"설치하고 켜 둔 뒤에 확인할 수 있어요 (켜져 있는 프로그램이 확인해요).");
            } else {
                g_upd_ticks = 0;
                g_upd_asked = TRUE;
                g_upd_asked_at = GetTickCount64();
                signal_guard(EV_UPDATE);
                SetDlgItemTextW(h, IDC_UPDINFO, L"새 버전을 확인하고 있어요…");
                EnableWindow(GetDlgItem(h, IDC_CHECKUPD), FALSE);
                bar_flow(GetDlgItem(h, IDC_UPDPROG), TRUE);
                ShowWindow(GetDlgItem(h, IDC_UPDPROG), SW_SHOW);
            }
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
    if (wcscmp(a1, L"--verify-update") == 0) return verify_cli(argc, argv);
    if (wcscmp(a1, L"--update-probe") == 0) return probe_cli(argc, argv);
    if (wcscmp(a1, L"--stop") == 0) {
        stop_guard_wait(3000);
        return guard_running() ? 1 : 0;
    }
    // 관리자 단계는 관리자 권한일 때만 (일반 권한으로 부르면 아무것도 하지 않아요)
    if (wcscmp(a1, L"--install") == 0) return is_elevated() ? do_install(argc > 2 ? argv[2] : NULL) : RC_BAD_ARGS;
    if (wcscmp(a1, L"--remove-task") == 0) return is_elevated() ? do_remove_task() : RC_BAD_ARGS;
    if (wcscmp(a1, L"--uninstall") == 0) return is_elevated() ? do_uninstall() : RC_BAD_ARGS;

    INITCOMMONCONTROLSEX icc = {sizeof icc, ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS};
    InitCommonControlsEx(&icc);
    DialogBoxParamW(inst, MAKEINTRESOURCEW(IDD_MAIN), NULL, dlg_proc, 0);
    return 0;
}
