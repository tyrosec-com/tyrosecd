/* lab: CPU nanoseconds per syscall of this process (getppid and a 1-byte read of /dev/zero), N iterations */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
static double cpu(void) { struct timespec t; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
int main(int argc, char **argv)
{
	long n = argc > 1 ? atol(argv[1]) : 5000000;
	char b[1]; int fd = open("/dev/zero", O_RDONLY);
	double t0 = cpu();
	for (long i = 0; i < n; i++) getppid();
	double t1 = cpu();
	for (long i = 0; i < n; i++) if (read(fd, b, 1) < 0) return 1;
	double t2 = cpu();
	printf("getppid %.0f ns  read %.0f ns", (t1 - t0) / n, (t2 - t1) / n);
	return 0;
}
