#ifndef R3DACTED_STORAGE_H
#define R3DACTED_STORAGE_H

#define MAX_NAME    128
#define MAX_SECRET  260   /* normalized base32 chars + NUL */
#define MAX_KEY     160   /* decoded key bytes */

typedef struct {
    wchar_t name[MAX_NAME];
    char secret[MAX_SECRET];      /* normalized base32 */
    unsigned char key[MAX_KEY];
    int keylen;
    int digits;
    int period;
    /* runtime only, not saved */
    unsigned __int64 ui_counter;
    int ui_remain;
} Account;

typedef struct {
    wchar_t servers[1024];
    int manual_offset_ms;         /* used only when NTP fails; refreshed after each sync */
} Settings;

/* How accounts.dat is protected. */
#define PROT_UNSET    (-1)
#define PROT_NONE     0   /* plain text */
#define PROT_DPAPI    1   /* Windows account (this user on this PC) */
#define PROT_PASSWORD 2   /* master password (any PC) */

#define SALT_LEN 16

typedef struct {
    int mode;
    /* PROT_PASSWORD only: derived keys, kept in memory so saving doesn't
       need the password again. */
    int have_key;
    unsigned int iterations;
    unsigned char salt[SALT_LEN];
    unsigned char enc_key[32];
    unsigned char mac_key[20];
} Protection;

#define STORAGE_OK             1
#define STORAGE_ERROR          0
#define STORAGE_NEED_PASSWORD (-1)   /* file uses a master password; pass one */
#define STORAGE_BAD_PASSWORD  (-2)

/* Finds the existing accounts.dat (next to the exe first, then in
   %APPDATA%\r3dacted2FA). 0 if neither folder is usable. */
int storage_init(void);
const wchar_t *storage_dir(void);        /* folder in use now */
int storage_has_accounts(void);          /* 0 on first run */
int storage_portable(void);              /* the exe's folder is writable */
/* Folder a file with this protection belongs in: %APPDATA%\r3dacted2FA for
   DPAPI, next to the exe (if writable) for a master password or none. */
const wchar_t *storage_dir_for(int mode);
void storage_cleanup(void);              /* at exit: drop an empty profile folder */

/* Loads accounts.dat. A missing file is STORAGE_OK with 0 accounts. On
   success prot->mode is the file's protection (and keys, for a password).
   password may be NULL; STORAGE_NEED_PASSWORD then means "ask and retry". */
int accounts_load(Account **out, int *count, Protection *prot, const wchar_t *password,
                  wchar_t *err, int errlen);
/* Saves into storage_dir_for(prot->mode), moving the files there if needed. */
int accounts_save(const Account *acc, int count, const Protection *prot, wchar_t *err, int errlen);

/* Picks a new random salt and derives keys from password (slow on purpose). */
int protection_set_password(Protection *p, const wchar_t *password);

void settings_load(Settings *s);
void settings_save(const Settings *s);
void settings_load_offset(Settings *s);
void settings_save_offset(const Settings *s);

#endif
