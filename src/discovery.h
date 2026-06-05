/* discovery.h — Postmaster PID, ELF symbol offset, /proc helpers */
#ifndef PGWT_DISCOVERY_H
#define PGWT_DISCOVERY_H

#include <sys/types.h>
#include <stdint.h>
#include <stdbool.h>

/* Find postmaster PID from pgdata/postmaster.pid. Returns 0 on error. */
pid_t pgwt_find_postmaster_pid(const char *pgdata);

/* True if pid runs in a different mount namespace than the calling process
 * (i.e. inside a container). */
bool pgwt_pid_in_container(pid_t pid);

/* Resolve absolute path to postgres binary via /proc/<pid>/exe.
 * For processes in another mount namespace (containers), the returned path is
 * rewritten as /proc/<pid>/root/<internal_path> so that file operations from
 * the host (open, readelf, libbpf uprobe attach) see the container's binary. */
int pgwt_find_pg_binary(pid_t pid, char *buf, size_t bufsz);

/* Like pgwt_find_pg_binary but also returns the in-namespace path (as it appears
 * inside the container) via *internal, and sets *in_container if the process
 * runs in a different mount namespace. Either output may be NULL. */
int pgwt_find_pg_binary_ex(pid_t pid, char *host, size_t hsz,
                           char *internal, size_t isz, bool *in_container);

/* Find symbol value in ELF binary (using libelf).
 * Returns the raw st_value from the ELF symbol table. */
uint64_t pgwt_find_symbol_offset(const char *binary, const char *symbol);

/* Find the load base address of the binary in the target process.
 * `binary_path` must match exactly the pathname shown in /proc/<pid>/maps
 * (i.e. the in-namespace path as the target process sees it, NOT the host
 * /proc/<pid>/root rewrite). Matching by basename is unsafe — other entries
 * in /proc/<pid>/maps (data files, shared libs in /usr/lib/postgresql/) may
 * share the substring and sort before the executable under ASLR. */
uint64_t pgwt_find_load_base(pid_t pid, const char *binary_path);

/* Resolve a symbol to its runtime virtual address in the target process.
 * Handles both PIE (ET_DYN) and non-PIE (ET_EXEC) binaries correctly.
 * `binary` is the host-accessible path used for ELF parsing.
 * `binary_internal` is the in-namespace path used to match /proc/<pid>/maps. */
uint64_t pgwt_resolve_symbol(const char *binary, const char *binary_internal,
                             const char *symbol, pid_t pid);

/* Read an 8-byte pointer from /proc/<pid>/mem at addr. Returns 0 on error. */
uint64_t pgwt_read_pointer(pid_t pid, uint64_t addr);

/* Detect PostgreSQL major version from the postgres binary.
 * Runs "<binary> --version" and parses "postgres (PostgreSQL) XX.Y".
 * For containerized postmasters (pid > 0 and in_container), the exec is
 * wrapped in nsenter so the binary finds its in-container shared libraries.
 * Returns major version (e.g. 14, 15, 16, 17, 18) or 0 on error. */
int pgwt_detect_pg_version(const char *pg_binary, pid_t pid, bool in_container);

/* Detect st_query_id offset in PgBackendStatus.
 * Tries: 1) DWARF debug info, 2) known offset table.
 * Returns offset in bytes, or 0 if unavailable. */
int pgwt_detect_query_id_offset(const char *pg_binary, int pg_major);

/* Detect st_activity_raw offset in PgBackendStatus.
 * Tries: 1) DWARF debug info, 2) known offset table.
 * Returns offset in bytes, or 0 if unavailable.
 * Note: st_activity_raw is a char* pointer (PG18+), not an inline array. */
int pgwt_detect_activity_offset(const char *pg_binary, int pg_major);

/* Auto-discover a running PostgreSQL postmaster.
 * Scans /proc for postgres processes, filters children.
 * Returns PID if exactly one postmaster found, 0 otherwise.
 * On multiple instances, prints a list to stderr. */
pid_t pgwt_auto_discover_postmaster(bool verbose);

/* Forward declaration */
struct pgwt_daemon;

/* Full discovery: resolve postmaster PID, binary, version, symbols.
 * Reads d->pgdata (empty string = auto-discover).
 * Fills d->postmaster_pid, my_wait_ptr_addr, my_be_entry_addr,
 * pg_major_version, st_query_id_offset.
 * Returns 0 on success, -1 on error. */
int pgwt_discover(struct pgwt_daemon *d);

/* Infer PGDATA from postmaster PID via /proc/<pid>/cwd.
 * Returns 0 on success, -1 on error. */
int pgwt_infer_pgdata(pid_t pid, char *buf, size_t bufsz);

#endif /* PGWT_DISCOVERY_H */
