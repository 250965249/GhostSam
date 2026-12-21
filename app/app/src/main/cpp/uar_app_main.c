/* App-local S9380 UAR runner. Launched directly from nativeLibraryDir, matching
 * DFRoot's no-ADB execution model; environment paths point at app-private
 * helper, ksud and boot-state files staged by LocalUarBackend. */
#include <stdio.h>

extern int uar_umh_run_exploit(int argc, char **argv);
int log_fd = 1;

int main(int argc, char **argv) {
  (void)setvbuf(stdout, NULL, _IOLBF, 0);
  (void)setvbuf(stderr, NULL, _IOLBF, 0);
  return uar_umh_run_exploit(argc, argv);
}
