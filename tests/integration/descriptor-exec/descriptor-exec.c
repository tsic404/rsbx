/*
 * descriptor-exec — the descriptor-exec probe for TC-9.
 *
 * TC-9 is judged on a descriptor execution performed by a real local program,
 * not by a unit-test seam: only the session's exec supervisor can tell a
 * descriptor that still names a stable daemon pathname from one that does not.
 * This program is that caller. It is statically linked so it brings no runtime
 * dependency of its own into the allowlist snapshot.
 *
 *   named <remote-path>
 *       open <remote-path> through the sandbox view, print this machine's init,
 *       then execveat(fd, "", AT_EMPTY_PATH) the program the descriptor names.
 *       The target must run on the daemon, so its identity mode reports the
 *       daemon's init.
 *   deleted <local-path> <tag>
 *       copy this ELF (plus a per-run marker) into <local-path>, open it, unlink
 *       it, and execveat the now-deleted descriptor. A plain kernel would still
 *       run that ELF, so any explicit failure is the sandbox's refusal. The
 *       marker in the copied bytes lets the carrier look for an upload.
 *   memfd <tag>
 *       the same ELF and marker in an anonymous memfd — no pathname at all.
 *       Must also be refused, with no remote process and no upload.
 *   identity
 *       print the init this process really sees and its argv[0]; this is what
 *       the named target runs, and what would appear if a refused descriptor
 *       had been executed.
 *
 * On a refused descriptor the program prints
 *   REFUSED mode=<deleted|memfd> errno=<n> reason=<text>
 * and exits 0: the refusal is the expected result, and the carrier judges it.
 * Any other failure exits nonzero, so a broken probe never looks like a pass.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char **environ;

__attribute__((noreturn, format(printf, 1, 2)))
static void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "descriptor-exec: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	exit(2);
}

/* init_comm reads the identity of the machine this process runs on. It is the
 * same observable the carriers compare for placement; a name is never
 * assumed. */
static void init_comm(char *buf, size_t cap)
{
	int fd;
	ssize_t n;

	if (cap == 0)
		die("identity buffer is empty");
	fd = open("/proc/1/comm", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		die("open /proc/1/comm: %s", strerror(errno));
	n = read(fd, buf, cap - 1);
	close(fd);
	if (n <= 0)
		die("read /proc/1/comm: %s", n < 0 ? strerror(errno) : "empty");
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = '\0';
}

static void announce_self(void)
{
	char comm[128];
	init_comm(comm, sizeof comm);
	printf("SELF-INIT=%s\n", comm);
	fflush(stdout);
}

/* own_elf returns this process's executable bytes. /proc/self/exe is the
 * running image, so a copied descriptor carries the same code the kernel would
 * have executed. */
static char *own_elf(size_t *len)
{
	int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	char *buf = NULL, *grown;
	size_t cap = 1 << 16, n = 0;
	ssize_t r;

	if (fd < 0)
		die("open /proc/self/exe: %s", strerror(errno));
	buf = malloc(cap + 1);
	if (!buf)
		die("malloc: %s", strerror(errno));
	for (;;) {
		if (n == cap) {
			cap *= 2;
			grown = realloc(buf, cap + 1);
			if (!grown)
				die("realloc: %s", strerror(errno));
			buf = grown;
		}
		r = read(fd, buf + n, cap - n);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			die("read /proc/self/exe: %s", strerror(errno));
		}
		if (r == 0)
			break;
		n += (size_t)r;
	}
	close(fd);
	*len = n;
	return buf;
}

static int write_all(int fd, const char *data, size_t len)
{
	size_t off = 0;
	ssize_t w;

	while (off < len) {
		w = write(fd, data + off, len - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += (size_t)w;
	}
	return 0;
}

/* executable_copy produces this ELF followed by a per-run marker. The marker
 * makes an upload observable: only a copy that reached the daemon would carry
 * it, because this buffer exists only in this machine's memory (and, for the
 * deleted case, in a file this machine deletes before the exec request). */
static char *executable_copy(const char *marker, size_t *len)
{
	size_t elf_len, marker_len = strlen(marker);
	char *elf = own_elf(&elf_len);
	char *buf = realloc(elf, elf_len + marker_len);
	if (!buf)
		die("realloc: %s", strerror(errno));
	memcpy(buf + elf_len, marker, marker_len);
	*len = elf_len + marker_len;
	return buf;
}

static int mode_named(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	char *argv[] = {"tc9-named", "identity", NULL};

	if (fd < 0)
		die("open %s: %s", path, strerror(errno));
	announce_self();
	syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
	/* A named descriptor exists; failing here is a real error, not a
	 * refusal, so it must be loud. */
	die("execveat named descriptor %s: %s", path, strerror(errno));
}

static int mode_deleted(const char *path, const char *tag)
{
	char marker[256];
	char argvbuf[256];
	char *argv[3];
	int fd, err;
	size_t len;
	char *bytes;

	snprintf(marker, sizeof marker, "TC9DEL-BYTES-%s", tag);
	bytes = executable_copy(marker, &len);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
	if (fd < 0)
		die("create %s: %s", path, strerror(errno));
	if (write_all(fd, bytes, len) != 0)
		die("write %s: %s", path, strerror(errno));
	if (fchmod(fd, 0755) != 0)
		die("chmod %s: %s", path, strerror(errno));
	close(fd);
	free(bytes);

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		die("open %s: %s", path, strerror(errno));
	if (unlink(path) != 0)
		die("unlink %s: %s", path, strerror(errno));
	printf("LOCAL-BYTES=%zu\n", len);
	fflush(stdout);
	announce_self();

	snprintf(argvbuf, sizeof argvbuf, "tc9-deleted-%s", tag);
	argv[0] = argvbuf;
	argv[1] = "identity";
	argv[2] = NULL;
	syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
	err = errno;
	printf("REFUSED mode=deleted errno=%d reason=%s\n", err, strerror(err));
	fflush(stdout);
	return 0;
}

static int mode_memfd(const char *tag)
{
	char marker[256];
	char argvbuf[256];
	char *argv[3];
	int fd, err;
	size_t len;
	char *bytes;

	snprintf(marker, sizeof marker, "TC9MEM-BYTES-%s", tag);
	bytes = executable_copy(marker, &len);
	fd = syscall(SYS_memfd_create, "descriptor-exec", 0);
	if (fd < 0)
		die("memfd_create: %s", strerror(errno));
	if (write_all(fd, bytes, len) != 0)
		die("write memfd: %s", strerror(errno));
	if (fchmod(fd, 0755) != 0)
		die("chmod memfd: %s", strerror(errno));
	free(bytes);
	printf("MEMFD-BYTES=%zu\n", len);
	fflush(stdout);
	announce_self();

	snprintf(argvbuf, sizeof argvbuf, "tc9-memfd-%s", tag);
	argv[0] = argvbuf;
	argv[1] = "identity";
	argv[2] = NULL;
	syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
	err = errno;
	printf("REFUSED mode=memfd errno=%d reason=%s\n", err, strerror(err));
	fflush(stdout);
	return 0;
}

static int mode_identity(void)
{
	char comm[128];
	init_comm(comm, sizeof comm);
	printf("TC9-IDENTITY init=%s argv0=%s\n", comm, program_invocation_name);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2)
		die("usage: descriptor-exec named <remote-path> | deleted <local-path> <tag> | memfd <tag> | identity");
	if (strcmp(argv[1], "named") == 0) {
		if (argc != 3)
			die("named takes one remote path");
		return mode_named(argv[2]);
	}
	if (strcmp(argv[1], "deleted") == 0) {
		if (argc != 4)
			die("deleted takes a local path and a tag");
		return mode_deleted(argv[2], argv[3]);
	}
	if (strcmp(argv[1], "memfd") == 0) {
		if (argc != 3)
			die("memfd takes a tag");
		return mode_memfd(argv[2]);
	}
	if (strcmp(argv[1], "identity") == 0)
		return mode_identity();
	die("unknown mode %s", argv[1]);
}
