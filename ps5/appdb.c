/* app.db access: one parameterized statement (snd0info, register.rs set_snd0info; the tile's row
 * count, tile_in_app_db), the title id list (is_registered, km_sqlite_title_ids) and the home-screen
 * icons of hidden installed games (km_sqlite_set_visible, km_sqlite_backup). Port of ShadowMountPlus sm_appdb.c: an open that never creates, a busy
 * timeout since the system holds app.db open, ?1 bound as text. */
#include <stdio.h>
#include <string.h>
#include "sqlite3.h"

/* Returns the rows changed, the first column of the first row for a query (SELECT COUNT(*)),
 * or -1 with sqlite's message in err. */
int km_sqlite_exec1(const char *path, const char *sql, const char *arg, char *err, size_t errlen) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (errlen)
        err[0] = '\0';
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_busy_timeout(db, 3000);
        rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    }
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 1, arg, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) {
        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE)
            ret = sqlite3_changes(db);
        else if (rc == SQLITE_ROW)
            ret = sqlite3_column_int(st, 0);
    }
    if (ret < 0 && errlen)
        snprintf(err, errlen, "%s (%d)", db ? sqlite3_errmsg(db) : "out of memory", rc);
    sqlite3_finalize(st);
    sqlite3_close(db);
    return ret;
}

/* SMP sm_appdb.c's title list: SELECT DISTINCT titleId FROM tbl_contentinfo WHERE titleId != '',
 * read-only, written to buf as "TID,TID,..." (NUL-terminated). Returns the row count, or -1 with the
 * error in err (also when buf is too small). One try with SMP's 250 ms busy timeout: the callers
 * fall back to a byte search of app.db. */
int km_sqlite_title_ids(const char *path, char *buf, size_t buflen, char *err, size_t errlen) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int n = 0;
    size_t len = 0;
    if (errlen)
        err[0] = '\0';
    if (!buflen)
        return -1;
    buf[0] = '\0';
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_busy_timeout(db, 250);
        rc = sqlite3_prepare_v2(db, "SELECT DISTINCT titleId FROM tbl_contentinfo WHERE titleId != ''", -1, &st, NULL);
    }
    while (rc == SQLITE_OK && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 0);
        if (!t) {
            rc = SQLITE_NOMEM;
            break;
        }
        size_t tl = strlen(t);
        if (len + tl + 2 > buflen) {
            rc = SQLITE_FULL;
            break;
        }
        if (len)
            buf[len++] = ',';
        memcpy(buf + len, t, tl);
        len += tl;
        buf[len] = '\0';
        n++;
        rc = SQLITE_OK;
    }
    if (rc != SQLITE_DONE) {
        if (errlen)
            snprintf(err, errlen, "%s (%d)", rc == SQLITE_FULL ? "buffer too small" : db ? sqlite3_errmsg(db) : "out of memory", rc);
        n = -1;
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return n;
}

/* Sets `visible` of the titles in `tids` (",TID,TID,") in every user's icon table, in one transaction that
 * writes only rows with another value. Returns the rows changed, or -1 with the error in err. */
int km_sqlite_set_visible(const char *path, const char *tids, int visible, char *err, size_t errlen) {
    sqlite3 *db = NULL;
    sqlite3_stmt *names = NULL;
    int changed = 0, tables = 0;
    if (errlen)
        err[0] = '\0';
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_busy_timeout(db, 3000);
        rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
    }
    if (rc == SQLITE_OK)
        rc = sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name GLOB 'tbl_iconinfo_[0-9]*'", -1, &names, NULL);
    while (rc == SQLITE_OK && (rc = sqlite3_step(names)) == SQLITE_ROW) {
        sqlite3_stmt *st = NULL;
        char *sql = sqlite3_mprintf("UPDATE \"%w\" SET visible = %d WHERE instr(?1, ',' || titleId || ',') > 0 AND visible IS NOT %d",
                                    (const char *)sqlite3_column_text(names, 0), visible, visible);
        rc = sql ? sqlite3_prepare_v2(db, sql, -1, &st, NULL) : SQLITE_NOMEM;
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_text(st, 1, tids, -1, SQLITE_TRANSIENT);
        if (rc == SQLITE_OK && (rc = sqlite3_step(st)) == SQLITE_DONE) {
            changed += sqlite3_changes(db);
            tables++;
            rc = SQLITE_OK;
        }
        sqlite3_finalize(st);
        sqlite3_free(sql);
    }
    if (rc == SQLITE_DONE)
        rc = tables ? SQLITE_OK : SQLITE_NOTFOUND;
    /* sqlite3_errmsg before the finalize and the rollback replace it. */
    if (rc != SQLITE_OK && errlen)
        snprintf(err, errlen, "%s (%d)", rc == SQLITE_NOTFOUND ? "no icon table" : db ? sqlite3_errmsg(db) : "out of memory", rc);
    sqlite3_finalize(names);
    if (rc == SQLITE_OK && (rc = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL)) != SQLITE_OK && errlen)
        snprintf(err, errlen, "%s (%d)", sqlite3_errmsg(db), rc);
    /* Closing rolls an open transaction back. */
    sqlite3_close(db);
    return rc == SQLITE_OK ? changed : -1;
}

/* Copies the database at `path` to the new file `out` (SQLite's backup, so a consistent one) and checks the
 * copy. Returns 0, or -1 with the error in err. */
int km_sqlite_backup(const char *path, const char *out, char *err, size_t errlen) {
    sqlite3 *src = NULL, *dst = NULL;
    sqlite3_stmt *st = NULL;
    int ok = 0;
    if (errlen)
        err[0] = '\0';
    int rc = sqlite3_open_v2(path, &src, SQLITE_OPEN_READONLY, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_busy_timeout(src, 3000);
        rc = sqlite3_open_v2(out, &dst, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    }
    if (rc == SQLITE_OK) {
        sqlite3_backup *b = sqlite3_backup_init(dst, "main", src, "main");
        if (b) {
            int step = sqlite3_backup_step(b, -1);
            rc = sqlite3_backup_finish(b);
            /* A busy source is documented as not reported by finish. */
            if (rc == SQLITE_OK && step != SQLITE_DONE)
                rc = step;
        } else {
            rc = sqlite3_errcode(dst);
        }
    }
    if (rc == SQLITE_OK && (rc = sqlite3_prepare_v2(dst, "PRAGMA quick_check(1)", -1, &st, NULL)) == SQLITE_OK) {
        const char *r = sqlite3_step(st) == SQLITE_ROW ? (const char *)sqlite3_column_text(st, 0) : NULL;
        ok = r && !strcmp(r, "ok");
        if (!ok && errlen)
            snprintf(err, errlen, "quick_check: %s", r ? r : "no answer");
    } else if (errlen) {
        snprintf(err, errlen, "%s (%d)", sqlite3_errstr(rc), rc);
    }
    sqlite3_finalize(st);
    sqlite3_close(dst);
    sqlite3_close(src);
    return ok ? 0 : -1;
}
