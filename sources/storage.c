/* Where accounts.dat lives depends on how it is protected:
     PROT_DPAPI              %APPDATA%\r3dacted2FA, since only this Windows user
                             can open it anyway
     PROT_PASSWORD/PROT_NONE next to r3dacted2FA.exe (portable), or
                             %APPDATA%\r3dacted2FA if that folder is read-only
   Saving moves the file (and settings.ini, a plain INI file kept beside it)
   when the protection changes.

   accounts.dat layout:
     "V2FAFILE" (8 bytes), version (1 byte, = 1), protection mode (1 byte), payload
   payload by mode:
     PROT_NONE      plain text
     PROT_DPAPI     CryptProtectData blob (only this Windows user on this PC)
     PROT_PASSWORD  iterations (4, big-endian) | salt (16) | iv (16) |
                    AES-256-CTR ciphertext | HMAC-SHA1 (20) over everything before it
   Files written by the first version have no header and are a bare DPAPI blob.

   The plain text is "R3DACTED2FA 1\n" followed by one line per account:
     name (UTF-8) TAB base32 secret TAB digits TAB period */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "storage.h"
#include "totp.h"
#include "aes.h"

#define TEXT_MAGIC "R3DACTED2FA 1\n"
#define FILE_MAGIC "V2FAFILE"
#define FILE_MAGIC_LEN 8
#define FILE_VERSION 1
#define HEADER_LEN (FILE_MAGIC_LEN + 2)
#define PW_HEADER_LEN (HEADER_LEN + 4 + SALT_LEN + 16)
#define MAC_LEN 20
#define PBKDF2_ITERATIONS 300000   /* stored per file, so it can be raised later */
#define DEFAULT_SERVERS L"gateway, pool.ntp.org, time.nist.gov"

static wchar_t g_portdir[MAX_PATH];   /* next to the exe; "" if not writable */
static wchar_t g_userdir[MAX_PATH];   /* %APPDATA%\r3dacted2FA; "" if unknown */
static wchar_t g_dir[MAX_PATH];       /* where the files are now */
static wchar_t g_accfile[MAX_PATH];
static wchar_t g_inifile[MAX_PATH];
static int g_found;                   /* accounts.dat exists in g_dir */

static const char g_entropy[] = "r3dacted2FA-accounts-v1";

/* ---------- folders ---------- */

static void set_paths(const wchar_t *dir)
{
    lstrcpynW(g_dir, dir, MAX_PATH);
    _snwprintf(g_accfile, MAX_PATH, L"%s\\accounts.dat", g_dir);
    _snwprintf(g_inifile, MAX_PATH, L"%s\\settings.ini", g_dir);
    g_accfile[MAX_PATH - 1] = 0;
    g_inifile[MAX_PATH - 1] = 0;
}

static int dir_writable(const wchar_t *dir)
{
    wchar_t probe[MAX_PATH];
    HANDLE h;
    _snwprintf(probe, MAX_PATH, L"%s\\r3dacted2fa-write-test.tmp", dir);
    probe[MAX_PATH - 1] = 0;
    h = CreateFileW(probe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(h);
    return 1;
}

static int file_in(const wchar_t *dir, const wchar_t *name)
{
    wchar_t p[MAX_PATH];
    if (!dir[0]) return 0;
    _snwprintf(p, MAX_PATH, L"%s\\%s", dir, name);
    p[MAX_PATH - 1] = 0;
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

int storage_init(void)
{
    wchar_t exedir[MAX_PATH], *slash;

    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, g_userdir)))
        lstrcatW(g_userdir, L"\\r3dacted2FA");
    else
        g_userdir[0] = 0;
    if (GetModuleFileNameW(NULL, exedir, MAX_PATH) && (slash = wcsrchr(exedir, L'\\')) != NULL) {
        *slash = 0;
        if (dir_writable(exedir)) lstrcpynW(g_portdir, exedir, MAX_PATH);
    }
    if (!g_portdir[0] && !g_userdir[0]) return 0;

    /* use the existing file; a portable copy wins over the profile one */
    if (file_in(g_portdir, L"accounts.dat")) { set_paths(g_portdir); g_found = 1; }
    else if (file_in(g_userdir, L"accounts.dat")) { set_paths(g_userdir); g_found = 1; }
    /* no accounts yet: start where settings.ini is, if anywhere; the first
       save moves it to the folder that matches the chosen protection */
    else if (file_in(g_portdir, L"settings.ini")) set_paths(g_portdir);
    else set_paths(g_userdir[0] ? g_userdir : g_portdir);
    return 1;
}

const wchar_t *storage_dir(void) { return g_dir; }
int storage_has_accounts(void) { return g_found; }
int storage_portable(void) { return g_portdir[0] != 0; }

void storage_cleanup(void)
{
    /* the profile folder is left empty after moving to portable when
       something (antivirus, indexer) still held the deleted file */
    if (g_userdir[0] && lstrcmpiW(g_dir, g_userdir) != 0) RemoveDirectoryW(g_userdir);
}

const wchar_t *storage_dir_for(int mode)
{
    if (mode == PROT_DPAPI) return g_userdir[0] ? g_userdir : g_portdir;
    return g_portdir[0] ? g_portdir : g_userdir;
}

static void set_err(wchar_t *err, int errlen, const wchar_t *msg)
{
    _snwprintf(err, errlen, L"%s (error %lu)", msg, GetLastError());
    err[errlen - 1] = 0;
}

/* ---------- password keys ---------- */

static int random_bytes(unsigned char *buf, DWORD len)
{
    HCRYPTPROV prov;
    BOOL ok;
    if (!CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
        return 0;
    ok = CryptGenRandom(prov, len, buf);
    CryptReleaseContext(prov, 0);
    return ok ? 1 : 0;
}

static void derive_keys(const wchar_t *password, Protection *p)
{
    char pw[1024];
    unsigned char master[20], t[20];
    int n = WideCharToMultiByte(CP_UTF8, 0, password, -1, pw, sizeof(pw), NULL, NULL);
    if (n <= 0) n = 1;  /* empty string */

    pbkdf2_hmac_sha1((const unsigned char *)pw, (size_t)(n - 1), p->salt, SALT_LEN, p->iterations, master);
    SecureZeroMemory(pw, sizeof(pw));

    /* split the master key into an AES key and a MAC key */
    hmac_sha1(master, 20, (const unsigned char *)"r3dacted2fa-enc-1", 17, p->enc_key);
    hmac_sha1(master, 20, (const unsigned char *)"r3dacted2fa-enc-2", 17, t);
    memcpy(p->enc_key + 20, t, 12);
    hmac_sha1(master, 20, (const unsigned char *)"r3dacted2fa-mac", 15, p->mac_key);
    SecureZeroMemory(master, sizeof(master));
    SecureZeroMemory(t, sizeof(t));
    p->have_key = 1;
}

int protection_set_password(Protection *p, const wchar_t *password)
{
    if (!random_bytes(p->salt, SALT_LEN)) return 0;
    p->iterations = PBKDF2_ITERATIONS;
    derive_keys(password, p);
    p->mode = PROT_PASSWORD;
    return 1;
}

static int const_time_eq(const unsigned char *a, const unsigned char *b, size_t n)
{
    unsigned char d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= (unsigned char)(a[i] ^ b[i]);
    return d == 0;
}

static unsigned int rd32(const unsigned char *p)
{
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) | ((unsigned int)p[2] << 8) | p[3];
}

/* ---------- text format ---------- */

static int parse_line(char *line, Account *a)
{
    char *f[4];
    int i;

    f[0] = line;
    for (i = 1; i < 4; i++) {
        char *t = strchr(f[i - 1], '\t');
        if (!t) return 0;
        *t = 0;
        f[i] = t + 1;
    }
    memset(a, 0, sizeof(*a));
    if (!MultiByteToWideChar(CP_UTF8, 0, f[0], -1, a->name, MAX_NAME)) return 0;
    if (strlen(f[1]) >= MAX_SECRET) return 0;
    strcpy(a->secret, f[1]);
    a->keylen = base32_decode(a->secret, a->key, MAX_KEY);
    a->digits = atoi(f[2]);
    a->period = atoi(f[3]);
    if (a->keylen <= 0 || a->digits < 6 || a->digits > 8 || a->period < 1 || a->period > 600)
        return 0;
    return 1;
}

/* Parses (and modifies) a NUL-terminated plain text buffer. */
static int parse_text(char *text, Account **out, int *count, wchar_t *err, int errlen)
{
    Account *acc = NULL;
    int n = 0, cap = 0;
    char *p;

    if (strncmp(text, TEXT_MAGIC, sizeof(TEXT_MAGIC) - 1) != 0) {
        lstrcpynW(err, L"accounts.dat has an unknown format", errlen);
        return 0;
    }
    p = text + sizeof(TEXT_MAGIC) - 1;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = 0;
        if (*p == '\r') p++;
        if (*p) {
            Account a;
            size_t l = strlen(p);
            if (l && p[l - 1] == '\r') p[l - 1] = 0;
            if (n == cap) {
                Account *grown;
                cap = cap ? cap * 2 : 16;
                grown = (Account *)realloc(acc, (size_t)cap * sizeof(Account));
                if (!grown) break;
                acc = grown;
            }
            if (parse_line(p, &a)) acc[n++] = a;
            SecureZeroMemory(&a, sizeof(a));
        }
        if (!nl) break;
        p = nl + 1;
    }
    *out = acc;
    *count = n;
    return 1;
}

static char *build_text(const Account *acc, int count, size_t *outlen)
{
    size_t cap = 64 + (size_t)count * (MAX_NAME * 3 + MAX_SECRET + 32), len;
    char *text = (char *)malloc(cap);
    int i;

    if (!text) return NULL;
    strcpy(text, TEXT_MAGIC);
    len = strlen(text);
    for (i = 0; i < count; i++) {
        char name[MAX_NAME * 3];
        WideCharToMultiByte(CP_UTF8, 0, acc[i].name, -1, name, sizeof(name), NULL, NULL);
        len += sprintf(text + len, "%s\t%s\t%d\t%d\n", name, acc[i].secret, acc[i].digits, acc[i].period);
    }
    *outlen = len;
    return text;
}

/* ---------- load ---------- */

int accounts_load(Account **out, int *count, Protection *prot, const wchar_t *password,
                  wchar_t *err, int errlen)
{
    HANDLE h;
    DWORD size, got;
    unsigned char *data;
    char *text = NULL;
    size_t textlen = 0;
    int rc, mode;

    *out = NULL;
    *count = 0;

    h = CreateFileW(g_accfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND) {
            if (prot->mode == PROT_UNSET) prot->mode = PROT_DPAPI;   /* new file default */
            return STORAGE_OK;
        }
        set_err(err, errlen, L"Could not open accounts.dat");
        return STORAGE_ERROR;
    }
    size = GetFileSize(h, NULL);
    data = (unsigned char *)malloc(size ? size : 1);
    if (!data || !ReadFile(h, data, size, &got, NULL) || got != size) {
        CloseHandle(h);
        free(data);
        set_err(err, errlen, L"Could not read accounts.dat");
        return STORAGE_ERROR;
    }
    CloseHandle(h);

    if (size >= HEADER_LEN && memcmp(data, FILE_MAGIC, FILE_MAGIC_LEN) == 0) {
        if (data[FILE_MAGIC_LEN] != FILE_VERSION) {
            free(data);
            lstrcpynW(err, L"accounts.dat was written by a newer version of r3dacted2FA", errlen);
            return STORAGE_ERROR;
        }
        mode = data[FILE_MAGIC_LEN + 1];
    } else {
        mode = -1;   /* first version: bare DPAPI blob */
    }

    if (mode == PROT_NONE) {
        textlen = size - HEADER_LEN;
        text = (char *)malloc(textlen + 1);
        memcpy(text, data + HEADER_LEN, textlen);
    } else if (mode == PROT_DPAPI || mode == -1) {
        DATA_BLOB in, plain, ent;
        in.pbData = data + (mode == -1 ? 0 : HEADER_LEN);
        in.cbData = size - (mode == -1 ? 0 : HEADER_LEN);
        ent.pbData = (BYTE *)g_entropy;
        ent.cbData = sizeof(g_entropy) - 1;
        if (!CryptUnprotectData(&in, NULL, &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &plain)) {
            free(data);
            set_err(err, errlen, L"Could not decrypt accounts.dat. It is protected with the Windows "
                                 L"account, so it only opens for the same Windows user on the same PC");
            return STORAGE_ERROR;
        }
        textlen = plain.cbData;
        text = (char *)malloc(textlen + 1);
        memcpy(text, plain.pbData, textlen);
        SecureZeroMemory(plain.pbData, plain.cbData);
        LocalFree(plain.pbData);
        mode = PROT_DPAPI;
    } else if (mode == PROT_PASSWORD) {
        Protection p;
        unsigned char mac[MAC_LEN];
        const unsigned char *iv;

        if (size < PW_HEADER_LEN + MAC_LEN) {
            free(data);
            lstrcpynW(err, L"accounts.dat is damaged (too short)", errlen);
            return STORAGE_ERROR;
        }
        prot->mode = PROT_PASSWORD;
        if (!password) { free(data); return STORAGE_NEED_PASSWORD; }

        memset(&p, 0, sizeof(p));
        p.mode = PROT_PASSWORD;
        p.iterations = rd32(data + HEADER_LEN);
        if (p.iterations < 1000 || p.iterations > 10000000) {
            free(data);
            lstrcpynW(err, L"accounts.dat is damaged (bad key settings)", errlen);
            return STORAGE_ERROR;
        }
        memcpy(p.salt, data + HEADER_LEN + 4, SALT_LEN);
        iv = data + HEADER_LEN + 4 + SALT_LEN;
        derive_keys(password, &p);

        hmac_sha1(p.mac_key, sizeof(p.mac_key), data, size - MAC_LEN, mac);
        if (!const_time_eq(mac, data + size - MAC_LEN, MAC_LEN)) {
            SecureZeroMemory(&p, sizeof(p));
            free(data);
            return STORAGE_BAD_PASSWORD;
        }
        textlen = size - PW_HEADER_LEN - MAC_LEN;
        text = (char *)malloc(textlen + 1);
        memcpy(text, data + PW_HEADER_LEN, textlen);
        aes256_ctr(p.enc_key, iv, (unsigned char *)text, textlen);
        *prot = p;
        SecureZeroMemory(&p, sizeof(p));
    } else {
        free(data);
        lstrcpynW(err, L"accounts.dat uses an unknown protection type", errlen);
        return STORAGE_ERROR;
    }

    SecureZeroMemory(data, size);
    free(data);
    text[textlen] = 0;
    rc = parse_text(text, out, count, err, errlen) ? STORAGE_OK : STORAGE_ERROR;
    SecureZeroMemory(text, textlen);
    free(text);
    if (rc == STORAGE_OK) prot->mode = mode;
    return rc;
}

/* ---------- save ---------- */

static int write_atomic(const wchar_t *path, const unsigned char *data, DWORD len, wchar_t *err, int errlen)
{
    wchar_t tmp[MAX_PATH];
    HANDLE h;
    DWORD wrote;
    int ok;

    /* write to a temp file, then swap it in so a crash can't truncate the data */
    _snwprintf(tmp, MAX_PATH, L"%s.tmp", path);
    tmp[MAX_PATH - 1] = 0;
    h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        set_err(err, errlen, L"Could not create accounts file");
        return 0;
    }
    ok = WriteFile(h, data, len, &wrote, NULL) && wrote == len;
    ok = FlushFileBuffers(h) && ok;
    CloseHandle(h);
    if (!ok) {
        set_err(err, errlen, L"Could not write accounts file");
        DeleteFileW(tmp);
        return 0;
    }
    if (!MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        set_err(err, errlen, L"Could not replace accounts.dat");
        DeleteFileW(tmp);
        return 0;
    }
    return 1;
}

/* Writes the file into the folder that matches its protection. If that is a
   different folder than before, settings.ini comes along and the old
   accounts.dat is deleted (only after the new one is safely written). */
static int write_to_home(int mode, const unsigned char *data, DWORD len, wchar_t *err, int errlen)
{
    const wchar_t *target = storage_dir_for(mode);
    wchar_t newacc[MAX_PATH], newini[MAX_PATH], olddir[MAX_PATH];
    int moving = lstrcmpiW(target, g_dir) != 0;

    _snwprintf(newacc, MAX_PATH, L"%s\\accounts.dat", target);
    _snwprintf(newini, MAX_PATH, L"%s\\settings.ini", target);
    newacc[MAX_PATH - 1] = 0;
    newini[MAX_PATH - 1] = 0;
    if (moving && file_in(target, L"accounts.dat")) {
        /* probably another copy's accounts: never overwrite them */
        _snwprintf(err, errlen, L"There is already an accounts.dat in %s (maybe from another copy of "
                   L"r3dacted2FA). Move or delete it first, then try again", target);
        err[errlen - 1] = 0;
        return 0;
    }
    CreateDirectoryW(target, NULL);   /* %APPDATA%\r3dacted2FA may not exist yet */
    if (!write_atomic(newacc, data, len, err, errlen)) return 0;

    if (moving) {
        lstrcpynW(olddir, g_dir, MAX_PATH);
        /* Windows keeps INI files open in a cache; flush it so the file can move */
        WritePrivateProfileStringW(NULL, NULL, NULL, g_inifile);
        if (file_in(olddir, L"settings.ini"))
            MoveFileExW(g_inifile, newini, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH);
        if (g_found) DeleteFileW(g_accfile);
        if (lstrcmpiW(olddir, g_userdir) == 0) RemoveDirectoryW(olddir);  /* only if now empty */
        set_paths(target);
    }
    g_found = 1;
    return 1;
}

int accounts_save(const Account *acc, int count, const Protection *prot, wchar_t *err, int errlen)
{
    size_t textlen = 0, outlen = 0;
    char *text = build_text(acc, count, &textlen);
    unsigned char *out = NULL;
    int ok = 0;

    if (!text) { lstrcpynW(err, L"Out of memory", errlen); return 0; }

    if (prot->mode == PROT_NONE) {
        outlen = HEADER_LEN + textlen;
        out = (unsigned char *)malloc(outlen);
        if (out) memcpy(out + HEADER_LEN, text, textlen);
    } else if (prot->mode == PROT_PASSWORD) {
        unsigned char *p;
        if (!prot->have_key) { lstrcpynW(err, L"No master password is set", errlen); goto done; }
        outlen = PW_HEADER_LEN + textlen + MAC_LEN;
        out = (unsigned char *)malloc(outlen);
        if (out) {
            p = out + HEADER_LEN;
            p[0] = (unsigned char)(prot->iterations >> 24); p[1] = (unsigned char)(prot->iterations >> 16);
            p[2] = (unsigned char)(prot->iterations >> 8);  p[3] = (unsigned char)prot->iterations;
            memcpy(p + 4, prot->salt, SALT_LEN);
            if (!random_bytes(p + 4 + SALT_LEN, 16)) {   /* fresh IV every save */
                set_err(err, errlen, L"Could not generate random data");
                goto done;
            }
            memcpy(out + PW_HEADER_LEN, text, textlen);
            aes256_ctr(prot->enc_key, p + 4 + SALT_LEN, out + PW_HEADER_LEN, textlen);
        }
    } else {   /* PROT_DPAPI */
        DATA_BLOB plain, enc, ent;
        plain.pbData = (BYTE *)text;
        plain.cbData = (DWORD)textlen;
        ent.pbData = (BYTE *)g_entropy;
        ent.cbData = sizeof(g_entropy) - 1;
        if (!CryptProtectData(&plain, L"r3dacted2FA accounts", &ent, NULL, NULL,
                              CRYPTPROTECT_UI_FORBIDDEN, &enc)) {
            set_err(err, errlen, L"Encrypting accounts failed");
            goto done;
        }
        outlen = HEADER_LEN + enc.cbData;
        out = (unsigned char *)malloc(outlen);
        if (out) memcpy(out + HEADER_LEN, enc.pbData, enc.cbData);
        LocalFree(enc.pbData);
    }

    if (!out) { lstrcpynW(err, L"Out of memory", errlen); goto done; }
    memcpy(out, FILE_MAGIC, FILE_MAGIC_LEN);
    out[FILE_MAGIC_LEN] = FILE_VERSION;
    out[FILE_MAGIC_LEN + 1] = (unsigned char)prot->mode;
    if (prot->mode == PROT_PASSWORD)
        hmac_sha1(prot->mac_key, sizeof(prot->mac_key), out, outlen - MAC_LEN, out + outlen - MAC_LEN);

    ok = write_to_home(prot->mode, out, (DWORD)outlen, err, errlen);

done:
    SecureZeroMemory(text, textlen);
    free(text);
    if (out) { SecureZeroMemory(out, outlen); free(out); }
    return ok;
}

/* ---------- settings ---------- */

void settings_load(Settings *s)
{
    GetPrivateProfileStringW(L"ntp", L"servers", DEFAULT_SERVERS, s->servers,
                             sizeof(s->servers) / sizeof(s->servers[0]), g_inifile);
    s->manual_offset_ms = 0;
    settings_load_offset(s);
}

void settings_load_offset(Settings *s)
{
    wchar_t num[32];
    double sec;
    GetPrivateProfileStringW(L"ntp", L"fallback_offset", L"0", num, 32, g_inifile);
    sec = _wtof(num);
    if (sec < -86400.0 || sec > 86400.0) sec = 0;
    s->manual_offset_ms = (int)(sec * 1000.0 + (sec < 0 ? -0.5 : 0.5));
}

void settings_save_offset(const Settings *s)
{
    wchar_t num[32];
    _snwprintf(num, 32, L"%.3f", (double)s->manual_offset_ms / 1000.0);
    num[31] = 0;
    WritePrivateProfileStringW(L"ntp", L"fallback_offset", num, g_inifile);
}

void settings_save(const Settings *s)
{
    WritePrivateProfileStringW(L"ntp", L"servers", s->servers, g_inifile);
    settings_save_offset(s);
}
