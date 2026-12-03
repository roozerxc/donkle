/* r3dacted2FA - tiny TOTP authenticator for Windows XP and later. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "resource.h"
#include "totp.h"
#include "ntp.h"
#include "storage.h"

#define WM_APP_NTPDONE (WM_APP + 1)
#define TIMER_TICK     1
#define TIMER_RETRY    2
#define RETRY_MS       30000
/* On startup, retry quickly a few times before giving up on NTP, so there is
   time to click "allow" in a firewall prompt. Codes stay hidden meanwhile. */
#define STARTUP_TRIES  4
#define QUICK_RETRY_MS 3000
#define NO_COUNTER     ((unsigned __int64)-1)
#define HIDDEN_COUNTER ((unsigned __int64)-2)
#define WARN_SECONDS   5

static HINSTANCE g_inst;
static HWND g_dlg, g_list;
static HFONT g_listfont;
static Account *g_acc;
static int g_count;
static Settings g_set;
static Protection g_prot = { PROT_UNSET };

static volatile LONG g_syncing;
static int g_ntp_ok;               /* have we ever synced this session */
static int g_first_done;           /* startup sync finished (ok or gave up) */
static int g_failed_tries;         /* failed startup attempts */
static __int64 g_ntp_offset;
static wchar_t g_ntp_server[256];
static __int64 g_last_clock_sec = -1;

/* ---------- time ---------- */

static __int64 effective_offset(void)
{
    return g_ntp_ok ? g_ntp_offset : (__int64)g_set.manual_offset_ms;
}

static __int64 now_corrected_ms(void)
{
    return unix_now_ms() + effective_offset();
}

/* Until the first sync attempt finishes we don't trust the local clock, so
   codes stay hidden instead of showing (and copying) wrong ones. */
static int codes_ready(void)
{
    return g_ntp_ok || g_first_done;
}

/* Codes are showing but no NTP server has confirmed the time this run, so
   they rely on the PC's clock (and time zone) being right. */
static int unsynced(void)
{
    return !g_ntp_ok && g_first_done;
}

static void code_text(const Account *a, unsigned __int64 counter, int spaced, wchar_t *out, int outlen)
{
    unsigned int c = hotp(a->key, (size_t)a->keylen, counter, a->digits);
    if (spaced && a->digits == 6)
        _snwprintf(out, outlen, L"%03u %03u", c / 1000, c % 1000);
    else if (spaced && a->digits == 8)
        _snwprintf(out, outlen, L"%04u %04u", c / 10000, c % 10000);
    else
        _snwprintf(out, outlen, L"%0*u", a->digits, c);
    out[outlen - 1] = 0;
}

/* ---------- UI helpers ---------- */

static void set_status(const wchar_t *fmt, ...)
{
    wchar_t buf[512];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 512, fmt, ap);
    va_end(ap);
    buf[511] = 0;
    SetDlgItemTextW(g_dlg, IDC_STATUS, buf);
}

static void update_clock(__int64 now_ms)
{
    wchar_t buf[256], src[300];
    __int64 sec = now_ms / 1000, off = effective_offset();
    ULARGE_INTEGER u;
    FILETIME ft, lft;
    SYSTEMTIME st, ust;

    if (sec == g_last_clock_sec) return;
    g_last_clock_sec = sec;

    u.QuadPart = (unsigned __int64)now_ms * 10000ULL + 116444736000000000ULL;
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    FileTimeToSystemTime(&ft, &ust);
    FileTimeToLocalFileTime(&ft, &lft);
    FileTimeToSystemTime(&lft, &st);

    if (g_ntp_ok)
        _snwprintf(src, 300, L"NTP: %s", g_ntp_server);
    else if (g_syncing || !g_first_done)
        lstrcpyW(src, L"syncing...");
    else if (g_set.manual_offset_ms)
        lstrcpyW(src, L"NOT SYNCED, saved offset");
    else
        lstrcpyW(src, L"NOT SYNCED, local clock");
    src[299] = 0;

    /* UTC is what the codes use: a wrong time zone shows up here even when
       the local time looks right. */
    _snwprintf(buf, 256, L"Time: %04u-%02u-%02u %02u:%02u:%02u  (UTC %02u:%02u)   Offset: %+.3f s  (%s)",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
               ust.wHour, ust.wMinute, (double)off / 1000.0, src);
    buf[255] = 0;
    SetDlgItemTextW(g_dlg, IDC_CLOCK, buf);
}

static void tick(void)
{
    __int64 now = now_corrected_ms();
    unsigned __int64 secs = (unsigned __int64)now / 1000;
    int i;

    if (!codes_ready()) {
        for (i = 0; i < g_count; i++) {
            if (g_acc[i].ui_counter != HIDDEN_COUNTER) {
                ListView_SetItemText(g_list, i, 1, L"syncing...");
                ListView_SetItemText(g_list, i, 2, L"");
                g_acc[i].ui_counter = HIDDEN_COUNTER;
                g_acc[i].ui_remain = -1;
            }
        }
        update_clock(now);
        return;
    }

    for (i = 0; i < g_count; i++) {
        Account *a = &g_acc[i];
        unsigned __int64 ctr = secs / (unsigned)a->period;
        int remain = (int)(a->period - (int)(secs % (unsigned)a->period));
        int was_warn = a->ui_remain > 0 && a->ui_remain <= WARN_SECONDS;
        wchar_t buf[32];

        if (ctr != a->ui_counter) {
            code_text(a, ctr, 1, buf, 32);
            ListView_SetItemText(g_list, i, 1, buf);
            a->ui_counter = ctr;
        }
        if (remain != a->ui_remain) {
            _snwprintf(buf, 32, L"%d s", remain);
            buf[31] = 0;
            ListView_SetItemText(g_list, i, 2, buf);
            a->ui_remain = remain;
            if (was_warn != (remain <= WARN_SECONDS))
                ListView_RedrawItems(g_list, i, i);
        }
    }
    update_clock(now);
}

static void invalidate_codes(void)
{
    int i;
    for (i = 0; i < g_count; i++) {
        g_acc[i].ui_counter = NO_COUNTER;
        g_acc[i].ui_remain = -1;
    }
    g_last_clock_sec = -1;
    tick();
    InvalidateRect(g_list, NULL, FALSE);
}

static void resize_columns(void)
{
    RECT rc;
    int wcode, wexp, wname;

    GetClientRect(g_list, &rc);
    wcode = ListView_GetStringWidth(g_list, L"8888 8888") + 28;
    wexp = ListView_GetStringWidth(g_list, L"Expires") + 24;
    wname = rc.right - wcode - wexp;
    if (wname < 80) wname = 80;
    ListView_SetColumnWidth(g_list, 0, wname);
    ListView_SetColumnWidth(g_list, 1, wcode);
    ListView_SetColumnWidth(g_list, 2, wexp);
}

static void refresh_list(int select)
{
    int i;
    SendMessageW(g_list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(g_list);
    for (i = 0; i < g_count; i++) {
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT;
        it.iItem = i;
        it.pszText = g_acc[i].name;
        SendMessageW(g_list, LVM_INSERTITEMW, 0, (LPARAM)&it);
    }
    if (select >= g_count) select = g_count - 1;
    if (select >= 0) {
        ListView_SetItemState(g_list, select, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_EnsureVisible(g_list, select, FALSE);
    }
    SendMessageW(g_list, WM_SETREDRAW, TRUE, 0);
    resize_columns();
    invalidate_codes();
}

static int selected_index(void)
{
    return ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
}

static int set_clipboard(HWND owner, const wchar_t *text)
{
    size_t bytes = (wcslen(text) + 1) * sizeof(wchar_t);
    HGLOBAL mem;
    void *p;

    if (!OpenClipboard(owner)) return 0;
    EmptyClipboard();
    mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) { CloseClipboard(); return 0; }
    p = GlobalLock(mem);
    memcpy(p, text, bytes);
    GlobalUnlock(mem);
    if (!SetClipboardData(CF_UNICODETEXT, mem)) {
        GlobalFree(mem);
        CloseClipboard();
        return 0;
    }
    CloseClipboard();
    return 1;
}

static void copy_selected(void)
{
    int i = selected_index();
    __int64 now;
    unsigned __int64 secs;
    wchar_t code[32];
    Account *a;

    if (i < 0 || i >= g_count) {
        set_status(L"Select an account first.");
        return;
    }
    if (!codes_ready()) {
        set_status(L"Still checking the time - wait a moment.");
        return;
    }
    a = &g_acc[i];
    now = now_corrected_ms();
    secs = (unsigned __int64)now / 1000;
    code_text(a, secs / (unsigned)a->period, 0, code, 32);
    if (set_clipboard(g_dlg, code))
        set_status(L"Copied code for \"%s\" (valid for %d more seconds).", a->name,
                   (int)(a->period - (int)(secs % (unsigned)a->period)));
    else
        set_status(L"Could not open the clipboard.");
    SecureZeroMemory(code, sizeof(code));
}

static void save_or_warn(void)
{
    wchar_t err[512];
    if (!accounts_save(g_acc, g_count, &g_prot, err, 512))
        MessageBoxW(g_dlg, err, L"r3dacted2FA - save failed", MB_ICONERROR);
}

static void remove_selected(void)
{
    int i = selected_index();
    wchar_t msg[400];

    if (i < 0 || i >= g_count) {
        set_status(L"Select an account first.");
        return;
    }
    _snwprintf(msg, 400, L"Remove \"%s\"?\n\nThe secret key will be deleted. Make sure you "
                         L"have another way to sign in to this account.", g_acc[i].name);
    msg[399] = 0;
    if (MessageBoxW(g_dlg, msg, L"Remove account", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
        return;

    SecureZeroMemory(&g_acc[i], sizeof(Account));
    memmove(&g_acc[i], &g_acc[i + 1], (size_t)(g_count - i - 1) * sizeof(Account));
    g_count--;
    save_or_warn();
    refresh_list(i);
    set_status(L"Account removed.");
}

/* ---------- NTP ---------- */

typedef struct {
    HWND hwnd;
    wchar_t servers[1024];
} SyncArgs;

static unsigned __stdcall sync_thread(void *p)
{
    SyncArgs *args = (SyncArgs *)p;
    NtpResult *r = (NtpResult *)calloc(1, sizeof(NtpResult));
    ntp_sync(args->servers, r);
    if (!PostMessageW(args->hwnd, WM_APP_NTPDONE, 0, (LPARAM)r))
        free(r);
    free(args);
    return 0;
}

static void start_sync(void)
{
    SyncArgs *args;
    uintptr_t th;

    if (InterlockedExchange(&g_syncing, 1)) return;
    args = (SyncArgs *)calloc(1, sizeof(SyncArgs));
    args->hwnd = g_dlg;
    lstrcpynW(args->servers, g_set.servers, 1024);
    EnableWindow(GetDlgItem(g_dlg, IDC_RESYNC), FALSE);
    set_status(L"Checking time with NTP server...");
    g_last_clock_sec = -1;

    th = _beginthreadex(NULL, 0, sync_thread, args, 0, NULL);
    if (!th) {
        free(args);
        InterlockedExchange(&g_syncing, 0);
        EnableWindow(GetDlgItem(g_dlg, IDC_RESYNC), TRUE);
        set_status(L"Could not start NTP thread.");
        return;
    }
    CloseHandle((HANDLE)th);
}

static void sync_done(NtpResult *r)
{
    InterlockedExchange(&g_syncing, 0);
    EnableWindow(GetDlgItem(g_dlg, IDC_RESYNC), TRUE);
    KillTimer(g_dlg, TIMER_RETRY);

    if (r->ok) {
        g_ntp_ok = 1;
        g_first_done = 1;
        g_ntp_offset = r->offset_ms;
        lstrcpynW(g_ntp_server, r->server, 256);
        /* remember it as the fallback for runs where NTP can't be reached */
        if (r->offset_ms > -86400000 && r->offset_ms < 86400000) {
            g_set.manual_offset_ms = (int)r->offset_ms;
            settings_save_offset(&g_set);
        }
        set_status(L"Time synced with %s: your clock is off by %+.3f s (round trip %d ms).",
                   r->server, (double)r->offset_ms / 1000.0, (int)r->delay_ms);
    } else if (g_ntp_ok) {
        set_status(L"NTP failed (%s). Keeping the previous offset from %s.", r->error, g_ntp_server);
    } else if (!g_first_done && ++g_failed_tries < STARTUP_TRIES) {
        set_status(L"NTP try %d/%d failed, retrying in %d s. Allow it if your firewall asks. (%s)",
                   g_failed_tries, STARTUP_TRIES, QUICK_RETRY_MS / 1000, r->error);
        SetTimer(g_dlg, TIMER_RETRY, QUICK_RETRY_MS, NULL);
    } else {
        g_first_done = 1;
        set_status(L"NTP failed: codes use your PC clock%s. Check its time and time zone. Retry every %d s. (%s)",
                   g_set.manual_offset_ms ? L" + saved offset" : L"",
                   RETRY_MS / 1000, r->error);
        SetTimer(g_dlg, TIMER_RETRY, RETRY_MS, NULL);
    }
    free(r);
    invalidate_codes();
}

/* ---------- flicker-free labels ----------
   A plain static erases its background and then draws the text on every
   SetWindowText, which shows as a blink when the clock updates each second.
   These labels paint into an off-screen bitmap and blit it in one go. */

static WNDPROC g_static_proc;

static LRESULT CALLBACK label_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps), mem;
        HBITMAP bmp, oldbmp;
        HFONT font, oldfont = NULL;
        HBRUSH bg;
        wchar_t text[512];

        GetClientRect(w, &rc);
        mem = CreateCompatibleDC(dc);
        bmp = CreateCompatibleBitmap(dc, rc.right > 0 ? rc.right : 1, rc.bottom > 0 ? rc.bottom : 1);
        oldbmp = (HBITMAP)SelectObject(mem, bmp);

        /* let the dialog pick colors exactly as it would for a normal static */
        bg = (HBRUSH)SendMessageW(GetParent(w), WM_CTLCOLORSTATIC, (WPARAM)mem, (LPARAM)w);
        FillRect(mem, &rc, bg ? bg : GetSysColorBrush(COLOR_BTNFACE));

        font = (HFONT)SendMessageW(w, WM_GETFONT, 0, 0);
        if (font) oldfont = (HFONT)SelectObject(mem, font);
        SetBkMode(mem, TRANSPARENT);
        GetWindowTextW(w, text, 512);
        DrawTextW(mem, text, -1, &rc, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);

        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        if (oldfont) SelectObject(mem, oldfont);
        SelectObject(mem, oldbmp);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(w, &ps);
        return 0;
    }
    case WM_SETTEXT: {
        /* update the text without the static's own erase+draw, then repaint */
        LRESULT r;
        SendMessageW(w, WM_SETREDRAW, FALSE, 0);
        r = CallWindowProcW(g_static_proc, w, msg, wp, lp);
        SendMessageW(w, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(w, NULL, FALSE);
        return r;
    }
    }
    return CallWindowProcW(g_static_proc, w, msg, wp, lp);
}

static void make_flicker_free(HWND dlg, int id)
{
    HWND w = GetDlgItem(dlg, id);
    WNDPROC old = (WNDPROC)SetWindowLongPtrW(w, GWLP_WNDPROC, (LONG_PTR)label_proc);
    if (!g_static_proc) g_static_proc = old;
}

/* ---------- layout ---------- */

#define A_MOVEX 1
#define A_MOVEY 2
#define A_GROWX 4
#define A_GROWY 8

typedef struct { int id; int flags; RECT rc; } Anchor;

static Anchor g_anchors[] = {
    { IDC_LIST,     A_GROWX | A_GROWY },
    { IDC_COPY,     A_MOVEX },
    { IDC_ADD,      A_MOVEX },
    { IDC_EDIT,     A_MOVEX },
    { IDC_REMOVE,   A_MOVEX },
    { IDC_RESYNC,   A_MOVEX },
    { IDC_SETTINGS, A_MOVEX },
    { IDC_CLOCK,    A_MOVEY | A_GROWX },
    { IDC_STATUS,   A_MOVEY | A_GROWX },
};
#define NUM_ANCHORS (sizeof(g_anchors) / sizeof(g_anchors[0]))
static SIZE g_init_client, g_min_window;

static void layout_init(HWND dlg)
{
    RECT rc;
    size_t i;
    GetClientRect(dlg, &rc);
    g_init_client.cx = rc.right;
    g_init_client.cy = rc.bottom;
    GetWindowRect(dlg, &rc);
    g_min_window.cx = rc.right - rc.left;
    g_min_window.cy = rc.bottom - rc.top;
    for (i = 0; i < NUM_ANCHORS; i++) {
        GetWindowRect(GetDlgItem(dlg, g_anchors[i].id), &g_anchors[i].rc);
        MapWindowPoints(NULL, dlg, (POINT *)&g_anchors[i].rc, 2);
    }
}

static void layout(HWND dlg, int cx, int cy)
{
    int dx = cx - g_init_client.cx, dy = cy - g_init_client.cy;
    HDWP dwp = BeginDeferWindowPos((int)NUM_ANCHORS);
    size_t i;

    for (i = 0; i < NUM_ANCHORS && dwp; i++) {
        const Anchor *a = &g_anchors[i];
        int x = a->rc.left + ((a->flags & A_MOVEX) ? dx : 0);
        int y = a->rc.top + ((a->flags & A_MOVEY) ? dy : 0);
        int w = (a->rc.right - a->rc.left) + ((a->flags & A_GROWX) ? dx : 0);
        int h = (a->rc.bottom - a->rc.top) + ((a->flags & A_GROWY) ? dy : 0);
        dwp = DeferWindowPos(dwp, GetDlgItem(dlg, a->id), NULL, x, y, w, h,
                             SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (dwp) EndDeferWindowPos(dwp);
    InvalidateRect(GetDlgItem(dlg, IDC_CLOCK), NULL, TRUE);
    InvalidateRect(GetDlgItem(dlg, IDC_STATUS), NULL, TRUE);
    resize_columns();
}

/* ---------- Add dialog ---------- */

static void sanitize_name(wchar_t *s)
{
    wchar_t *start = s, *end;
    for (; *s; s++)
        if (*s == L'\t' || *s == L'\r' || *s == L'\n') *s = L' ';
    s = start;
    while (*s == L' ') s++;
    if (s != start) memmove(start, s, (wcslen(s) + 1) * sizeof(wchar_t));
    end = start + wcslen(start);
    while (end > start && end[-1] == L' ') *--end = 0;
}

/* lp is -1 to add a new account, otherwise the index of the account to edit. */
static INT_PTR CALLBACK add_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    int edit = (int)GetWindowLongPtrW(h, DWLP_USER);
    const wchar_t *cap = edit >= 0 ? L"Edit account" : L"Add account";

    switch (msg) {
    case WM_INITDIALOG:
        SetWindowLongPtrW(h, DWLP_USER, lp);
        edit = (int)lp;
        SendDlgItemMessageW(h, IDC_NAME, EM_LIMITTEXT, MAX_NAME - 1, 0);
        SendDlgItemMessageW(h, IDC_SECRET, EM_LIMITTEXT, 512, 0);
        SendDlgItemMessageW(h, IDC_PERIOD, EM_LIMITTEXT, 3, 0);
        SendDlgItemMessageW(h, IDC_DIGITS, CB_ADDSTRING, 0, (LPARAM)L"6");
        SendDlgItemMessageW(h, IDC_DIGITS, CB_ADDSTRING, 0, (LPARAM)L"7");
        SendDlgItemMessageW(h, IDC_DIGITS, CB_ADDSTRING, 0, (LPARAM)L"8");
        SendDlgItemMessageW(h, IDC_DIGITS, CB_SETCURSEL, 0, 0);
        SetDlgItemInt(h, IDC_PERIOD, 30, FALSE);
        if (edit >= 0 && edit < g_count) {
            const Account *a = &g_acc[edit];
            SetWindowTextW(h, L"Edit account");
            SetDlgItemTextW(h, IDC_NAME, a->name);
            SetDlgItemTextA(h, IDC_SECRET, a->secret);
            SendDlgItemMessageW(h, IDC_DIGITS, CB_SETCURSEL, (WPARAM)(a->digits - 6), 0);
            SetDlgItemInt(h, IDC_PERIOD, (UINT)a->period, FALSE);
        }
        return TRUE;

    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            Account a;
            wchar_t secret[520];
            BOOL ok;
            int n;

            memset(&a, 0, sizeof(a));
            GetDlgItemTextW(h, IDC_NAME, a.name, MAX_NAME);
            sanitize_name(a.name);
            if (!a.name[0]) {
                MessageBoxW(h, L"Please enter a name.", cap, MB_ICONEXCLAMATION);
                SetFocus(GetDlgItem(h, IDC_NAME));
                return TRUE;
            }

            GetDlgItemTextW(h, IDC_SECRET, secret, 520);
            n = base32_normalize(secret, a.secret, MAX_SECRET);
            SecureZeroMemory(secret, sizeof(secret));
            if (n > 0) a.keylen = base32_decode(a.secret, a.key, MAX_KEY);
            if (n <= 0 || a.keylen <= 0) {
                SecureZeroMemory(&a, sizeof(a));
                MessageBoxW(h, L"That secret key is not valid.\n\nIt should be base32: letters A-Z "
                               L"and digits 2-7 (spaces are fine).", cap, MB_ICONEXCLAMATION);
                SetFocus(GetDlgItem(h, IDC_SECRET));
                return TRUE;
            }
            if (a.keylen < 10 &&
                MessageBoxW(h, L"This key is unusually short. Use it anyway?", cap,
                            MB_YESNO | MB_ICONQUESTION) != IDYES) {
                SecureZeroMemory(&a, sizeof(a));
                return TRUE;
            }

            a.digits = 6 + (int)SendDlgItemMessageW(h, IDC_DIGITS, CB_GETCURSEL, 0, 0);
            a.period = (int)GetDlgItemInt(h, IDC_PERIOD, &ok, FALSE);
            if (!ok || a.period < 1 || a.period > 600) {
                SecureZeroMemory(&a, sizeof(a));
                MessageBoxW(h, L"Period must be between 1 and 600 seconds (usually 30).",
                            cap, MB_ICONEXCLAMATION);
                SetFocus(GetDlgItem(h, IDC_PERIOD));
                return TRUE;
            }

            if (edit >= 0 && edit < g_count) {
                SecureZeroMemory(&g_acc[edit], sizeof(Account));
                g_acc[edit] = a;
            } else {
                Account *grown = (Account *)realloc(g_acc, (size_t)(g_count + 1) * sizeof(Account));
                if (!grown) {
                    SecureZeroMemory(&a, sizeof(a));
                    return TRUE;
                }
                g_acc = grown;
                g_acc[g_count++] = a;
            }
            SecureZeroMemory(&a, sizeof(a));
            save_or_warn();
            EndDialog(h, IDOK);
            return TRUE;
        }
        if (LOWORD(wp) == IDCANCEL) {
            EndDialog(h, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

/* ---------- master password dialog ---------- */

typedef struct {
    int confirm;            /* 1 = choose a new password (asks twice) */
    const wchar_t *prompt;
    wchar_t pw[256];        /* result */
} PwRequest;

static void set_window_icons(HWND h)
{
    SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)LoadImageW(g_inst, MAKEINTRESOURCEW(IDI_APP),
                 IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_SHARED));
    SendMessageW(h, WM_SETICON, ICON_SMALL, (LPARAM)LoadImageW(g_inst, MAKEINTRESOURCEW(IDI_APP),
                 IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
}

static INT_PTR CALLBACK password_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    PwRequest *rq = (PwRequest *)GetWindowLongPtrW(h, DWLP_USER);

    switch (msg) {
    case WM_INITDIALOG:
        rq = (PwRequest *)lp;
        SetWindowLongPtrW(h, DWLP_USER, lp);
        SetDlgItemTextW(h, IDC_PW_PROMPT, rq->prompt);
        SendDlgItemMessageW(h, IDC_PW1, EM_LIMITTEXT, 255, 0);
        SendDlgItemMessageW(h, IDC_PW2, EM_LIMITTEXT, 255, 0);
        if (!rq->confirm) {
            ShowWindow(GetDlgItem(h, IDC_PW2), SW_HIDE);
            ShowWindow(GetDlgItem(h, IDC_PW2_LABEL), SW_HIDE);
        }
        if (!GetWindow(h, GW_OWNER)) {
            /* startup unlock: no main window yet, so give it a taskbar button */
            SetWindowLongPtrW(h, GWL_EXSTYLE, GetWindowLongPtrW(h, GWL_EXSTYLE) | WS_EX_APPWINDOW);
            set_window_icons(h);
            SetForegroundWindow(h);
        }
        SetFocus(GetDlgItem(h, IDC_PW1));
        return FALSE;

    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            wchar_t pw2[256];
            GetDlgItemTextW(h, IDC_PW1, rq->pw, 256);
            if (rq->confirm) {
                if (!rq->pw[0]) {
                    MessageBoxW(h, L"Please enter a password.", L"Master password", MB_ICONEXCLAMATION);
                    return TRUE;
                }
                GetDlgItemTextW(h, IDC_PW2, pw2, 256);
                if (wcscmp(rq->pw, pw2) != 0) {
                    SecureZeroMemory(pw2, sizeof(pw2));
                    SecureZeroMemory(rq->pw, sizeof(rq->pw));
                    SetDlgItemTextW(h, IDC_PW1, L"");
                    SetDlgItemTextW(h, IDC_PW2, L"");
                    MessageBoxW(h, L"The passwords don't match.", L"Master password", MB_ICONEXCLAMATION);
                    SetFocus(GetDlgItem(h, IDC_PW1));
                    return TRUE;
                }
                SecureZeroMemory(pw2, sizeof(pw2));
                if (wcslen(rq->pw) < 8 &&
                    MessageBoxW(h, L"That password is shorter than 8 characters, which is easy to guess "
                                   L"if someone gets a copy of accounts.dat. Use it anyway?",
                                L"Master password", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                    return TRUE;
            }
            SetDlgItemTextW(h, IDC_PW1, L"");
            SetDlgItemTextW(h, IDC_PW2, L"");
            EndDialog(h, IDOK);
            return TRUE;
        }
        if (LOWORD(wp) == IDCANCEL) {
            SecureZeroMemory(rq->pw, sizeof(rq->pw));
            SetDlgItemTextW(h, IDC_PW1, L"");
            SetDlgItemTextW(h, IDC_PW2, L"");
            EndDialog(h, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

/* Asks for a new master password and derives keys into p. 0 if cancelled. */
static int prompt_new_password(HWND owner, Protection *p)
{
    PwRequest rq;
    HCURSOR old;
    int ok;

    memset(&rq, 0, sizeof(rq));
    rq.confirm = 1;
    rq.prompt = L"Choose a master password. You'll need it every time r3dacted2FA starts. "
                L"If you forget it, the accounts can't be recovered.";
    if (DialogBoxParamW(g_inst, MAKEINTRESOURCEW(IDD_PASSWORD), owner, password_proc, (LPARAM)&rq) != IDOK)
        return 0;
    old = SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_WAIT));
    ok = protection_set_password(p, rq.pw);
    SetCursor(old);
    SecureZeroMemory(rq.pw, sizeof(rq.pw));
    if (!ok)
        MessageBoxW(owner, L"Could not generate random data for the password.", L"r3dacted2FA", MB_ICONERROR);
    return ok;
}

static int confirm_no_protection(HWND owner)
{
    return MessageBoxW(owner, L"Without protection your 2FA secrets are saved as plain text in "
                              L"accounts.dat.\n\nAnyone or any program that can read that file can "
                              L"generate your codes. Turn protection off anyway?",
                       L"r3dacted2FA", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}

/* ---------- first run: choose the protection ---------- */

#define FIRSTRUN_MODE(m) (100 + (m))   /* dialog result for a chosen mode */

static INT_PTR CALLBACK firstrun_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_INITDIALOG:
        set_window_icons(h);
        CheckRadioButton(h, IDC_PROT_DPAPI, IDC_PROT_NONE, IDC_PROT_DPAPI);
        ShowWindow(GetDlgItem(h, IDC_FR_NOTE), storage_portable() ? SW_HIDE : SW_SHOW);
        SetForegroundWindow(h);
        SetFocus(GetDlgItem(h, IDC_PROT_DPAPI));
        return FALSE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            int mode = IsDlgButtonChecked(h, IDC_PROT_PASSWORD) ? PROT_PASSWORD :
                       IsDlgButtonChecked(h, IDC_PROT_NONE) ? PROT_NONE : PROT_DPAPI;
            EndDialog(h, FIRSTRUN_MODE(mode));
            return TRUE;
        }
        if (LOWORD(wp) == IDCANCEL) {
            EndDialog(h, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

/* No accounts file yet: ask how to protect it, then create it (empty) in
   the matching folder. 0 if the user chose Exit. */
static int first_run(void)
{
    for (;;) {
        INT_PTR r = DialogBoxParamW(g_inst, MAKEINTRESOURCEW(IDD_FIRSTRUN), NULL, firstrun_proc, 0);
        wchar_t err[512];
        int mode;

        if (r < FIRSTRUN_MODE(PROT_NONE) || r > FIRSTRUN_MODE(PROT_PASSWORD)) return 0;
        mode = (int)(r - FIRSTRUN_MODE(0));
        SecureZeroMemory(&g_prot, sizeof(g_prot));
        g_prot.mode = mode;
        if (mode == PROT_PASSWORD && !prompt_new_password(NULL, &g_prot)) continue;
        if (mode == PROT_NONE && !confirm_no_protection(NULL)) continue;
        if (!accounts_save(NULL, 0, &g_prot, err, 512)) {
            MessageBoxW(NULL, err, L"r3dacted2FA - could not create accounts.dat", MB_ICONERROR);
            return 0;
        }
        return 1;
    }
}

/* ---------- Settings dialog ---------- */

static Protection s_newprot;   /* protection being edited in the Settings dialog */

static void prot_ui(HWND h)
{
    int id = s_newprot.mode == PROT_PASSWORD ? IDC_PROT_PASSWORD :
             s_newprot.mode == PROT_NONE ? IDC_PROT_NONE : IDC_PROT_DPAPI;
    CheckRadioButton(h, IDC_PROT_DPAPI, IDC_PROT_NONE, id);
    EnableWindow(GetDlgItem(h, IDC_CHANGEPW), s_newprot.mode == PROT_PASSWORD);
    ShowWindow(GetDlgItem(h, IDC_PROT_WARN), s_newprot.mode == PROT_NONE ? SW_SHOW : SW_HIDE);
    /* the folder follows the protection: show where it will be saved */
    SetDlgItemTextW(h, IDC_DATAPATH, storage_dir_for(s_newprot.mode));
}

static int prot_changed(const Protection *a, const Protection *b)
{
    return a->mode != b->mode ||
           (a->mode == PROT_PASSWORD && memcmp(a->salt, b->salt, SALT_LEN) != 0);
}

static INT_PTR CALLBACK settings_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_INITDIALOG:
        SendDlgItemMessageW(h, IDC_SERVERS, EM_LIMITTEXT, 1023, 0);
    {
        wchar_t num[32];
        SendDlgItemMessageW(h, IDC_OFFSET, EM_LIMITTEXT, 16, 0);
        SetDlgItemTextW(h, IDC_SERVERS, g_set.servers);
        _snwprintf(num, 32, L"%.3f", (double)g_set.manual_offset_ms / 1000.0);
        num[31] = 0;
        SetDlgItemTextW(h, IDC_OFFSET, num);
        s_newprot = g_prot;
        if (s_newprot.mode == PROT_UNSET) s_newprot.mode = PROT_DPAPI;
        prot_ui(h);
        return TRUE;
    }

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_PROT_DPAPI:
            s_newprot.mode = PROT_DPAPI;
            prot_ui(h);
            return TRUE;
        case IDC_PROT_PASSWORD:
            if (s_newprot.mode != PROT_PASSWORD) {
                if (s_newprot.have_key || prompt_new_password(h, &s_newprot))
                    s_newprot.mode = PROT_PASSWORD;
            }
            prot_ui(h);
            return TRUE;
        case IDC_CHANGEPW:
            prompt_new_password(h, &s_newprot);
            prot_ui(h);
            return TRUE;
        case IDC_PROT_NONE:
            if (s_newprot.mode != PROT_NONE && confirm_no_protection(h))
                s_newprot.mode = PROT_NONE;
            prot_ui(h);
            return TRUE;
        }
        if (LOWORD(wp) == IDOK) {
            wchar_t num[32], *end;
            double sec;
            GetDlgItemTextW(h, IDC_OFFSET, num, 32);
            for (end = num; *end; end++)
                if (*end == L',') *end = L'.';   /* accept 1,5 as well as 1.5 */
            sec = wcstod(num, &end);
            while (*end == L' ') end++;
            if (end == num || *end || sec < -86400.0 || sec > 86400.0) {
                MessageBoxW(h, L"Fallback offset must be a number of seconds between "
                               L"-86400 and 86400, for example -11.784.",
                            L"Settings", MB_ICONEXCLAMATION);
                SetFocus(GetDlgItem(h, IDC_OFFSET));
                return TRUE;
            }
            if (s_newprot.mode != PROT_PASSWORD) {
                /* drop password keys we no longer need */
                s_newprot.have_key = 0;
                s_newprot.iterations = 0;
                SecureZeroMemory(s_newprot.salt, sizeof(s_newprot.salt));
                SecureZeroMemory(s_newprot.enc_key, sizeof(s_newprot.enc_key));
                SecureZeroMemory(s_newprot.mac_key, sizeof(s_newprot.mac_key));
            }
            if (prot_changed(&s_newprot, &g_prot)) {
                wchar_t err[512], before[MAX_PATH];
                lstrcpynW(before, storage_dir(), MAX_PATH);
                if (!accounts_save(g_acc, g_count, &s_newprot, err, 512)) {
                    MessageBoxW(h, err, L"r3dacted2FA - save failed", MB_ICONERROR);
                    return TRUE;
                }
                g_prot = s_newprot;
                if (lstrcmpiW(before, storage_dir()) != 0)
                    set_status(L"Accounts moved to %s.", storage_dir());
            }
            SecureZeroMemory(&s_newprot, sizeof(s_newprot));
            GetDlgItemTextW(h, IDC_SERVERS, g_set.servers, 1024);
            g_set.manual_offset_ms = (int)(sec * 1000.0 + (sec < 0 ? -0.5 : 0.5));
            settings_save(&g_set);
            EndDialog(h, IDOK);
            return TRUE;
        }
        if (LOWORD(wp) == IDCANCEL) {
            SecureZeroMemory(&s_newprot, sizeof(s_newprot));
            EndDialog(h, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

/* ---------- main dialog ---------- */

static LRESULT on_list_notify(NMHDR *nh)
{
    switch (nh->code) {
    case NM_CUSTOMDRAW: {
        NMLVCUSTOMDRAW *cd = (NMLVCUSTOMDRAW *)nh;
        switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            return CDRF_NOTIFYITEMDRAW;
        case CDDS_ITEMPREPAINT:
            return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int i = (int)cd->nmcd.dwItemSpec;
            int warn = cd->iSubItem >= 1 && i < g_count &&
                       g_acc[i].ui_remain > 0 && g_acc[i].ui_remain <= WARN_SECONDS;
            cd->clrText = warn ? RGB(200, 0, 0) : GetSysColor(COLOR_WINDOWTEXT);
            return CDRF_DODEFAULT;
        }
        }
        return CDRF_DODEFAULT;
    }
    case NM_DBLCLK:
        copy_selected();
        return 0;
    case LVN_KEYDOWN: {
        NMLVKEYDOWN *k = (NMLVKEYDOWN *)nh;
        if (k->wVKey == VK_DELETE) remove_selected();
        else if (k->wVKey == VK_F2) PostMessageW(g_dlg, WM_COMMAND, IDC_EDIT, 0);
        else if (k->wVKey == 'C' && GetKeyState(VK_CONTROL) < 0) copy_selected();
        return 0;
    }
    }
    return 0;
}

static INT_PTR CALLBACK main_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_INITDIALOG: {
        LOGFONTW lf;
        LVCOLUMNW col;
        HFONT dlgfont = (HFONT)SendMessageW(h, WM_GETFONT, 0, 0);

        g_dlg = h;
        g_list = GetDlgItem(h, IDC_LIST);

        /* load each size separately so the 16x16 pixel art is used as-is */
        SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)LoadImageW(g_inst, MAKEINTRESOURCEW(IDI_APP),
                     IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_SHARED));
        SendMessageW(h, WM_SETICON, ICON_SMALL, (LPARAM)LoadImageW(g_inst, MAKEINTRESOURCEW(IDI_APP),
                     IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));

        ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        if (dlgfont && GetObjectW(dlgfont, sizeof(lf), &lf)) {
            lf.lfHeight = lf.lfHeight * 3 / 2;
            g_listfont = CreateFontIndirectW(&lf);
            SendMessageW(g_list, WM_SETFONT, (WPARAM)g_listfont, FALSE);
        }

        memset(&col, 0, sizeof(col));
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
        col.cx = 100;
        col.fmt = LVCFMT_LEFT;
        col.pszText = L"Name";
        SendMessageW(g_list, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        col.pszText = L"Code";
        SendMessageW(g_list, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);
        col.pszText = L"Expires";
        SendMessageW(g_list, LVM_INSERTCOLUMNW, 2, (LPARAM)&col);

        make_flicker_free(h, IDC_CLOCK);
        make_flicker_free(h, IDC_STATUS);
        layout_init(h);
        start_sync();
        refresh_list(0);
        SetTimer(h, TIMER_TICK, 200, NULL);
        SetFocus(g_list);
        return FALSE;
    }

    case WM_TIMER:
        if (wp == TIMER_TICK) tick();
        else if (wp == TIMER_RETRY) {
            KillTimer(h, TIMER_RETRY);
            start_sync();
        }
        return TRUE;

    case WM_SIZE:
        if (wp != SIZE_MINIMIZED) layout(h, LOWORD(lp), HIWORD(lp));
        return TRUE;

    case WM_CTLCOLORSTATIC: {
        /* red clock and status lines while codes depend on the unsynced PC clock */
        int id = GetDlgCtrlID((HWND)lp);
        if ((id == IDC_CLOCK || id == IDC_STATUS) && unsynced()) {
            SetTextColor((HDC)wp, RGB(200, 0, 0));
            SetBkColor((HDC)wp, GetSysColor(COLOR_BTNFACE));
            return (INT_PTR)GetSysColorBrush(COLOR_BTNFACE);
        }
        return FALSE;
    }

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        if (g_min_window.cx) {
            mm->ptMinTrackSize.x = g_min_window.cx;
            mm->ptMinTrackSize.y = g_min_window.cy;
        }
        return TRUE;
    }

    case WM_NOTIFY: {
        NMHDR *nh = (NMHDR *)lp;
        if (nh->idFrom == IDC_LIST) {
            SetWindowLongPtrW(h, DWLP_MSGRESULT, on_list_notify(nh));
            return TRUE;
        }
        break;
    }

    case WM_APP_NTPDONE:
        sync_done((NtpResult *)lp);
        return TRUE;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDOK:
        case IDC_COPY:
            copy_selected();
            return TRUE;
        case IDC_ADD:
            if (DialogBoxParamW(g_inst, MAKEINTRESOURCEW(IDD_ADD), h, add_proc, (LPARAM)-1) == IDOK) {
                refresh_list(g_count - 1);
                set_status(L"Added \"%s\".", g_acc[g_count - 1].name);
            }
            return TRUE;
        case IDC_EDIT: {
            int i = selected_index();
            if (i < 0 || i >= g_count) {
                set_status(L"Select an account first.");
                return TRUE;
            }
            if (DialogBoxParamW(g_inst, MAKEINTRESOURCEW(IDD_ADD), h, add_proc, (LPARAM)i) == IDOK) {
                refresh_list(i);
                set_status(L"Saved changes to \"%s\".", g_acc[i].name);
            }
            return TRUE;
        }
        case IDC_REMOVE:
            remove_selected();
            return TRUE;
        case IDC_RESYNC:
            start_sync();
            return TRUE;
        case IDC_SETTINGS:
            if (DialogBoxParamW(g_inst, MAKEINTRESOURCEW(IDD_SETTINGS), h, settings_proc, 0) == IDOK)
                start_sync();
            return TRUE;
        case IDCANCEL:
            /* Esc shouldn't close the app by accident; the close box still works */
            if (GetKeyState(VK_ESCAPE) < 0) return TRUE;
            KillTimer(h, TIMER_TICK);
            KillTimer(h, TIMER_RETRY);
            EndDialog(h, 0);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    INITCOMMONCONTROLSEX icc;
    WSADATA wsa;
    wchar_t err[512];
    HANDLE mutex;
    int rc;

    (void)prev; (void)cmd; (void)show;
    g_inst = inst;

    mutex = CreateMutexW(NULL, FALSE, L"Local\\r3dacted2FA.SingleInstance");
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(L"#32770", L"r3dacted2FA");
        if (other) {
            ShowWindow(other, SW_RESTORE);
            SetForegroundWindow(other);
        }
        return 0;
    }

    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (!storage_init()) {
        MessageBoxW(NULL, L"Could not find a writable folder for the accounts file.", L"r3dacted2FA", MB_ICONERROR);
        return 1;
    }
    if (!storage_has_accounts()) {
        if (!first_run()) {
            WSACleanup();
            if (mutex) CloseHandle(mutex);
            return 0;
        }
    }
    rc = accounts_load(&g_acc, &g_count, &g_prot, NULL, err, 512);
    while (rc == STORAGE_NEED_PASSWORD || rc == STORAGE_BAD_PASSWORD) {
        PwRequest rq;
        HCURSOR old;
        memset(&rq, 0, sizeof(rq));
        rq.prompt = rc == STORAGE_BAD_PASSWORD
                        ? L"Wrong password. Try again."
                        : L"Your accounts are protected with a master password. Enter it to unlock them.";
        if (DialogBoxParamW(inst, MAKEINTRESOURCEW(IDD_PASSWORD), NULL, password_proc, (LPARAM)&rq) != IDOK) {
            WSACleanup();
            if (mutex) CloseHandle(mutex);
            return 0;
        }
        old = SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_WAIT));
        rc = accounts_load(&g_acc, &g_count, &g_prot, rq.pw, err, 512);
        SetCursor(old);
        SecureZeroMemory(rq.pw, sizeof(rq.pw));
    }
    if (rc != STORAGE_OK) {
        wchar_t msg[1024];
        _snwprintf(msg, 1024, L"%s.\n\nFolder: %s\n\nThe file was left untouched.", err, storage_dir());
        msg[1023] = 0;
        MessageBoxW(NULL, msg, L"r3dacted2FA", MB_ICONERROR);
        return 1;
    }

    /* e.g. a DPAPI file next to the exe: move it where its protection belongs */
    if (lstrcmpiW(storage_dir_for(g_prot.mode), storage_dir()) != 0) {
        wchar_t msg[1400], before[MAX_PATH];
        int moved;
        lstrcpynW(before, storage_dir(), MAX_PATH);
        moved = accounts_save(g_acc, g_count, &g_prot, err, 512);
        if (moved)
            _snwprintf(msg, 1400, L"Your accounts were moved from\n%s\nto\n%s\n\n%s", before, storage_dir(),
                       g_prot.mode == PROT_DPAPI
                           ? L"They are protected with your Windows account, which only works for this "
                             L"user on this PC, so they're kept in your user profile."
                           : L"Files with a master password or no protection are portable, so they're "
                             L"kept next to r3dacted2FA.exe.");
        else
            _snwprintf(msg, 1400, L"Your accounts should be moved to\n%s\nbut that failed:\n%s.\n\n"
                       L"They stay in %s for now.", storage_dir_for(g_prot.mode), err, before);
        msg[1399] = 0;
        MessageBoxW(NULL, msg, L"r3dacted2FA", moved ? MB_ICONINFORMATION : MB_ICONWARNING);
    }
    settings_load(&g_set);

    DialogBoxParamW(inst, MAKEINTRESOURCEW(IDD_MAIN), NULL, main_proc, 0);

    if (g_acc) {
        SecureZeroMemory(g_acc, (size_t)g_count * sizeof(Account));
        free(g_acc);
    }
    SecureZeroMemory(&g_prot, sizeof(g_prot));
    storage_cleanup();
    if (g_listfont) DeleteObject(g_listfont);
    WSACleanup();
    if (mutex) CloseHandle(mutex);
    return 0;
}
