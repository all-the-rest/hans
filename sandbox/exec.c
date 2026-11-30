/*
 * hans-sandbox — kernel-enforced, per-command sandbox for Hans.
 *
 * One Hans container can host many users without one container per user:
 * every command runs in its own process with
 *   - a dedicated UID (when started as root),
 *   - Landlock filesystem rules (workspace + tmp writable, system dirs read-only),
 *   - a seccomp filter that blocks network sockets and dangerous syscalls,
 *   - resource limits.
 *
 * Landlock is inherited across fork/exec and cannot be removed, so child
 * processes stay inside the same domain. No namespaces or extra containers.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define HANS_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define HANS_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "hans-sandbox supports x86_64 and aarch64"
#endif

#define MAX_FILTER 512

static struct sock_filter filter[MAX_FILTER];
static size_t filter_len = 0;

static int ll_create(const struct landlock_ruleset_attr *attr, size_t size, unsigned int flags) {
  return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int ll_add(int fd, const struct landlock_path_beneath_attr *attr, unsigned int flags) {
  return (int)syscall(__NR_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, attr, flags);
}

static int ll_restrict(int fd, unsigned int flags) {
  return (int)syscall(__NR_landlock_restrict_self, fd, flags);
}

static uint64_t fs_rights(int abi, int writable) {
  uint64_t rights = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
  if (!writable) return rights;
  rights |= LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
            LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
            LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
            LANDLOCK_ACCESS_FS_MAKE_SYM;
#ifdef LANDLOCK_ACCESS_FS_REFER
  if (abi >= 2) rights |= LANDLOCK_ACCESS_FS_REFER;
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
  if (abi >= 3) rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
  return rights;
}

/* Add a path rule. Missing paths are ignored (images differ). A file rule
 * never carries READ_DIR, which the kernel rejects for non-directories. */
static int add_path(int ruleset_fd, const char *path, uint64_t requested, int required) {
  int fd = open(path, O_PATH | O_CLOEXEC);
  if (fd < 0) {
    if (required) fprintf(stderr, "hans-sandbox: cannot open %s: %s\n", path, strerror(errno));
    return required ? -1 : 0;
  }
  struct stat st;
  if (fstat(fd, &st) < 0) {
    close(fd);
    return required ? -1 : 0;
  }
  uint64_t rights = requested;
  if (!S_ISDIR(st.st_mode)) rights &= ~((uint64_t)LANDLOCK_ACCESS_FS_READ_DIR);

  struct landlock_path_beneath_attr attr = {0};
  attr.allowed_access = rights;
  attr.parent_fd = fd;
  int rc = ll_add(ruleset_fd, &attr, 0);
  close(fd);
  if (rc < 0 && required) {
    fprintf(stderr, "hans-sandbox: landlock rule for %s failed: %s\n", path, strerror(errno));
  }
  return required ? rc : 0;
}

static int apply_landlock(const char *workspace, const char *tmp) {
  int abi = ll_create(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 1) {
    fprintf(stderr, "hans-sandbox: Landlock unavailable: %s\n", strerror(errno));
    return -1;
  }

  const uint64_t rw = fs_rights(abi, 1);
  const uint64_t ro = fs_rights(abi, 0);

  struct landlock_ruleset_attr ruleset = {0};
  ruleset.handled_access_fs = rw;
#if defined(LANDLOCK_ACCESS_NET_BIND_TCP) && defined(LANDLOCK_ACCESS_NET_CONNECT_TCP)
  if (abi >= 4) {
    ruleset.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
  }
#endif

  int ruleset_fd = ll_create(&ruleset, sizeof(ruleset), 0);
  if (ruleset_fd < 0) {
    fprintf(stderr, "hans-sandbox: landlock_create_ruleset failed: %s\n", strerror(errno));
    return -1;
  }

  if (add_path(ruleset_fd, workspace, rw, 1) < 0) return -1;
  add_path(ruleset_fd, tmp, rw, 0);

  /* Runtime paths. The Hans app and its config are deliberately not listed. */
  static const char *system_paths[] = {
      "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/opt",
      "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
      "/etc/passwd", "/etc/group", "/etc/nsswitch.conf",
      "/etc/ssl", "/etc/ca-certificates", "/etc/pki",
      "/etc/hosts", "/etc/resolv.conf", "/etc/localtime", "/etc/terminfo",
      "/usr/share/terminfo", NULL,
  };
  for (int i = 0; system_paths[i] != NULL; i++) add_path(ruleset_fd, system_paths[i], ro, 0);

  static const char *devices[] = {"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", NULL};
  for (int i = 0; devices[i] != NULL; i++) {
    add_path(ruleset_fd, devices[i], LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
  }

  /* /proc is deliberately not exposed: its world-readable cmdline/status
   * files leak command lines across tenants even with dedicated UIDs. */

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
    fprintf(stderr, "hans-sandbox: no_new_privs failed: %s\n", strerror(errno));
    return -1;
  }
  if (ll_restrict(ruleset_fd, 0) < 0) {
    fprintf(stderr, "hans-sandbox: landlock_restrict_self failed: %s\n", strerror(errno));
    return -1;
  }
  close(ruleset_fd);
  return 0;
}

static void emit(struct sock_filter insn) {
  if (filter_len < MAX_FILTER) filter[filter_len++] = insn;
}

static void stmt(uint16_t code, uint32_t k) {
  emit((struct sock_filter){.code = code, .jt = 0, .jf = 0, .k = k});
}

static void jump(uint16_t code, uint32_t k, uint8_t jt, uint8_t jf) {
  emit((struct sock_filter){.code = code, .jt = jt, .jf = jf, .k = k});
}

static void deny_syscall(int nr) {
  jump(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 1);
  stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
}

static int apply_seccomp(void) {
  stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
  jump(BPF_JMP | BPF_JEQ | BPF_K, HANS_AUDIT_ARCH, 1, 0);
  stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
  stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

  /* Only AF_UNIX may be created. Every other socket family (AF_INET,
   * AF_INET6, AF_PACKET, AF_NETLINK, AF_VSOCK, AF_BLUETOOTH, ...) gets
   * EPERM, so no network socket can be created and no unknown family slips
   * through an incomplete deny list. */
  size_t socket_slot = filter_len;
  jump(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 0);
  stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
  jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 1, 0);
  stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
  stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
  filter[socket_slot].jf = (uint8_t)(filter_len - socket_slot - 2);

  /* Syscalls that could weaken the sandbox or touch the host. */
  static const int denied[] = {
#ifdef __NR_mount
      __NR_mount,
#endif
#ifdef __NR_umount2
      __NR_umount2,
#endif
#ifdef __NR_pivot_root
      __NR_pivot_root,
#endif
#ifdef __NR_chroot
      __NR_chroot,
#endif
#ifdef __NR_unshare
      __NR_unshare,
#endif
#ifdef __NR_setns
      __NR_setns,
#endif
#ifdef __NR_ptrace
      __NR_ptrace,
#endif
#ifdef __NR_process_vm_readv
      __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
      __NR_process_vm_writev,
#endif
#ifdef __NR_bpf
      __NR_bpf,
#endif
#ifdef __NR_perf_event_open
      __NR_perf_event_open,
#endif
#ifdef __NR_kexec_load
      __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
      __NR_kexec_file_load,
#endif
#ifdef __NR_reboot
      __NR_reboot,
#endif
#ifdef __NR_swapon
      __NR_swapon,
#endif
#ifdef __NR_swapoff
      __NR_swapoff,
#endif
#ifdef __NR_init_module
      __NR_init_module,
#endif
#ifdef __NR_finit_module
      __NR_finit_module,
#endif
#ifdef __NR_delete_module
      __NR_delete_module,
#endif
#ifdef __NR_open_by_handle_at
      __NR_open_by_handle_at,
#endif
#ifdef __NR_name_to_handle_at
      __NR_name_to_handle_at,
#endif
#ifdef __NR_keyctl
      __NR_keyctl,
#endif
#ifdef __NR_add_key
      __NR_add_key,
#endif
#ifdef __NR_request_key
      __NR_request_key,
#endif
#ifdef __NR_userfaultfd
      __NR_userfaultfd,
#endif
#ifdef __NR_io_uring_setup
      __NR_io_uring_setup,
#endif
#ifdef __NR_io_uring_enter
      __NR_io_uring_enter,
#endif
#ifdef __NR_io_uring_register
      __NR_io_uring_register,
#endif
#ifdef __NR_syslog
      __NR_syslog,
#endif
#ifdef __NR_acct
      __NR_acct,
#endif
#ifdef __NR_settimeofday
      __NR_settimeofday,
#endif
#ifdef __NR_clock_settime
      __NR_clock_settime,
#endif
#ifdef __NR_adjtimex
      __NR_adjtimex,
#endif
#ifdef __NR_sethostname
      __NR_sethostname,
#endif
#ifdef __NR_setdomainname
      __NR_setdomainname,
#endif
#ifdef __NR_iopl
      __NR_iopl,
#endif
#ifdef __NR_ioperm
      __NR_ioperm,
#endif
  };
  for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++) deny_syscall(denied[i]);

  stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

  struct sock_fprog program = {.len = (unsigned short)filter_len, .filter = filter};
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) < 0) {
    fprintf(stderr, "hans-sandbox: seccomp filter failed: %s\n", strerror(errno));
    return -1;
  }
  return 0;
}

static long number(const char *text) {
  char *end = NULL;
  errno = 0;
  long value = strtol(text, &end, 10);
  if (errno != 0 || end == text || *end != '\0') {
    fprintf(stderr, "hans-sandbox: invalid number: %s\n", text);
    exit(125);
  }
  return value;
}

static void limit(int resource, rlim_t value) {
  struct rlimit r = {.rlim_cur = value, .rlim_max = value};
  if (setrlimit(resource, &r) < 0) {
    fprintf(stderr, "hans-sandbox: setrlimit(%d) failed: %s\n", resource, strerror(errno));
  }
}

static void make_dir(const char *path) {
  if (!path) return;
  if (mkdir(path, 0700) < 0 && errno != EEXIST) {
    fprintf(stderr, "hans-sandbox: mkdir %s failed: %s\n", path, strerror(errno));
  }
}

int main(int argc, char **argv) {
  const char *workspace = NULL;
  const char *tmp = NULL;
  long uid = -1;
  long gid = -1;
  int probe = 0;
  int index = 1;

  for (; index < argc; index++) {
    if (strcmp(argv[index], "--probe") == 0) {
      probe = 1;
      continue;
    }
    if (strcmp(argv[index], "--") == 0) {
      index++;
      break;
    }
    if (index + 1 >= argc) break;
    const char *value = argv[index + 1];
    if (strcmp(argv[index], "--workspace") == 0) {
      workspace = value;
    } else if (strcmp(argv[index], "--tmp") == 0) {
      tmp = value;
    } else if (strcmp(argv[index], "--uid") == 0) {
      uid = number(value);
    } else if (strcmp(argv[index], "--gid") == 0) {
      gid = number(value);
    } else {
      fprintf(stderr, "hans-sandbox: unknown option %s\n", argv[index]);
      return 125;
    }
    index++;
  }

  int abi = ll_create(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (probe) {
    printf("landlock_abi=%d\n", abi);
    return abi >= 1 ? 0 : 2;
  }

  if (!workspace || !tmp) {
    fprintf(stderr, "hans-sandbox: --workspace and --tmp are required\n");
    return 125;
  }
  if (index >= argc) {
    fprintf(stderr, "hans-sandbox: no command given (use -- command)\n");
    return 125;
  }

  make_dir(workspace);
  make_dir(tmp);

  limit(RLIMIT_CORE, 0);
  limit(RLIMIT_NOFILE, 1024);
  limit(RLIMIT_FSIZE, 256 * 1024 * 1024);
  limit(RLIMIT_CPU, 300);
  /* Bounded virtual memory even without a per-user cgroup. */
  limit(RLIMIT_AS, (rlim_t)2 * 1024 * 1024 * 1024);

  int uid_isolation = 0;
  if (uid >= 0) {
    if (geteuid() != 0) {
      fprintf(stderr, "hans-sandbox: --uid requires root\n");
      return 125;
    }
    uid_isolation = 1;
    if (gid < 0) gid = uid;
    if (setgroups(0, NULL) < 0) {
      fprintf(stderr, "hans-sandbox: setgroups failed: %s\n", strerror(errno));
      return 125;
    }
    if (setgid((gid_t)gid) < 0) {
      fprintf(stderr, "hans-sandbox: setgid failed: %s\n", strerror(errno));
      return 125;
    }
    if (setuid((uid_t)uid) < 0) {
      fprintf(stderr, "hans-sandbox: setuid failed: %s\n", strerror(errno));
      return 125;
    }
    /* Per-UID process limit only makes sense with a dedicated UID. */
    limit(RLIMIT_NPROC, 512);
  }

  if (chdir(workspace) < 0) {
    fprintf(stderr, "hans-sandbox: chdir %s failed: %s\n", workspace, strerror(errno));
    return 125;
  }
  if (tmp) setenv("TMPDIR", tmp, 1);
  setenv("HOME", workspace, 1);

  if (apply_landlock(workspace, tmp) < 0) return 126;
  if (apply_seccomp() < 0) return 126;

  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

  execvp(argv[index], &argv[index]);
  fprintf(stderr, "hans-sandbox: exec %s failed: %s\n", argv[index], strerror(errno));
  return 127;
}
