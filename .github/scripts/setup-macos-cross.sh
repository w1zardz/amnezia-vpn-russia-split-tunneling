#!/usr/bin/env bash
# Генерирует минимальный TAPI v4 SDK macOS 11.0+ (CoreFoundation + libSystem + libiconv)
# и настраивает кросс-компиляцию Universal2 (arm64 + x86_64) через clang + ld64.lld + llvm-lipo
# на Linux-раннерах без зависимости от macOS VM и Xcode.
set -Eeuo pipefail

BASE_DIR="${RUNNER_TEMP:-/tmp}/amnezia-macos-cross"
SDK_DIR="${BASE_DIR}/MacOSX14.0.sdk"
BIN_DIR="${BASE_DIR}/bin"

rm -rf "${BASE_DIR}"
mkdir -p \
  "${BIN_DIR}" \
  "${SDK_DIR}/System/Library/Frameworks/CoreFoundation.framework" \
  "${SDK_DIR}/usr/lib" \
  "${SDK_DIR}/usr/include/sys"

CLANG_BIN="$(command -v clang)"
LLVM_AR_BIN="$(command -v llvm-ar)"
LLVM_LIPO_BIN="$(command -v llvm-lipo)"
LLVM_OBJDUMP_BIN="$(command -v llvm-objdump)"
LD64_BIN="$(command -v ld64.lld || true)"
if [[ -z "${LD64_BIN}" ]]; then
  for cand in /usr/lib/llvm-*/bin/ld64.lld; do
    if [[ -x "${cand}" ]]; then
      LD64_BIN="${cand}"
      break
    fi
  done
fi
if [[ -z "${LD64_BIN}" ]]; then
  LLD_RAW="$(command -v ld.lld || command -v lld)"
  ln -sf "${LLD_RAW}" "${BIN_DIR}/ld64.lld"
  LD64_BIN="${BIN_DIR}/ld64.lld"
fi

cat > "${SDK_DIR}/SDKSettings.json" <<'EOF'
{"Version":"14.0","CanonicalName":"macosx14.0","DisplayName":"macOS 14.0","MinimalDisplayName":"14.0","MaximumDeploymentTarget":"14.0.99","DefaultProperties":{"PLATFORM_NAME":"macosx","MACOSX_DEPLOYMENT_TARGET":"11.0"},"SupportedTargets":{"macosx":{"Archs":["arm64","arm64e","x86_64"],"LLVMTargetTripleVendor":"apple","LLVMTargetTripleSys":"macosx","LLVMTargetTripleEnvironment":"","DefaultDeploymentTarget":"11.0","MinimumDeploymentTarget":"11.0","MaximumDeploymentTarget":"14.0.99"}}}
EOF

# Минимальные C-заголовки для сборки ring (cc-rs) под macOS arm64 / x86_64.
cat > "${SDK_DIR}/usr/include/assert.h" <<'EOF'
#pragma once
#define assert(x) ((void)0)
EOF

cat > "${SDK_DIR}/usr/include/errno.h" <<'EOF'
#pragma once
extern int *__error(void);
#define errno (*__error())
EOF

cat > "${SDK_DIR}/usr/include/stdlib.h" <<'EOF'
#pragma once
#include <stddef.h>
void abort(void);
void *malloc(size_t);
void *calloc(size_t, size_t);
void *realloc(void *, size_t);
void free(void *);
EOF

cat > "${SDK_DIR}/usr/include/string.h" <<'EOF'
#pragma once
#include <stddef.h>
void *memcpy(void *, const void *, size_t);
void *memmove(void *, const void *, size_t);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
void *memchr(const void *, int, size_t);
size_t strlen(const char *);
EOF

cat > "${SDK_DIR}/usr/include/TargetConditionals.h" <<'EOF'
#pragma once
#define TARGET_OS_MAC 1
#define TARGET_OS_OSX 1
#define TARGET_OS_IPHONE 0
#define TARGET_OS_IOS 0
#define TARGET_OS_WATCH 0
#define TARGET_OS_TV 0
#define TARGET_OS_SIMULATOR 0
#define TARGET_OS_EMBEDDED 0
EOF

cat > "${SDK_DIR}/usr/include/Availability.h" <<'EOF'
#pragma once
EOF

cat > "${SDK_DIR}/usr/include/AvailabilityMacros.h" <<'EOF'
#pragma once
EOF

cat > "${SDK_DIR}/usr/include/unistd.h" <<'EOF'
#pragma once
#include <stddef.h>
#include <sys/types.h>
EOF

cat > "${SDK_DIR}/usr/include/sys/types.h" <<'EOF'
#pragma once
#include <stddef.h>
#include <stdint.h>
typedef long ssize_t;
EOF

cat > "${SDK_DIR}/usr/include/sys/sysctl.h" <<'EOF'
#pragma once
#include <stddef.h>
int sysctlbyname(const char *, void *, size_t *, const void *, size_t);
EOF

cat > "${SDK_DIR}/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation.tbd" <<'EOF'
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]
install-name:    '/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation'
current-version: 3502.1.255
compatibility-version: 150
exports:
  - targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]
    symbols:         [ _CFArrayCreate, _CFArrayGetCount, _CFArrayGetTypeID,
                       _CFArrayGetValueAtIndex, _CFBooleanGetTypeID, _CFBooleanGetValue,
                       _CFDictionaryCreate, _CFDictionaryGetCount,
                       _CFDictionaryGetKeysAndValues, _CFDictionaryGetTypeID,
                       _CFGetTypeID, _CFNumberCreate, _CFNumberGetTypeID,
                       _CFNumberGetValue, _CFPreferencesCopyAppValue,
                       _CFPreferencesSetAppValue, _CFPreferencesSynchronize,
                       _CFRelease, _CFStringCreateWithBytes, _CFStringGetBytes,
                       _CFStringGetCStringPtr, _CFStringGetCharacters,
                       _CFStringGetLength, _CFStringGetTypeID,
                       _CFTimeZoneCopySystem, _CFTimeZoneGetName, _CFTimeZoneResetSystem,
                       _kCFBooleanFalse, _kCFBooleanTrue, _kCFPreferencesAnyHost,
                       _kCFPreferencesCurrentUser, _kCFTypeArrayCallBacks,
                       _kCFTypeDictionaryKeyCallBacks, _kCFTypeDictionaryValueCallBacks ]
...
EOF

cat > "${SDK_DIR}/usr/lib/libiconv.tbd" <<'EOF'
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]
install-name:    '/usr/lib/libiconv.2.dylib'
current-version: 7
compatibility-version: 7
exports:
  - targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]
    symbols:         [ _iconv, _iconv_close, _iconv_open ]
...
EOF
cp "${SDK_DIR}/usr/lib/libiconv.tbd" "${SDK_DIR}/usr/lib/libiconv.2.tbd"

cat > "${SDK_DIR}/usr/lib/libresolv.tbd" <<'EOF'
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]
install-name:    '/usr/lib/libresolv.9.dylib'
current-version: 1
compatibility-version: 1
...
EOF

# Собираем все внешние POSIX/Darwin-символы из установленного rustlib обоих таргетов + базовый список.
ARM_LIBDIR="$(rustc --print target-libdir --target aarch64-apple-darwin)"
X64_LIBDIR="$(rustc --print target-libdir --target x86_64-apple-darwin)"

BASE_SYMS=(
  ___bzero ___error ___stack_chk_fail ___stack_chk_guard ___stderrp ___stdinp ___stdoutp
  __dyld_get_image_header __dyld_get_image_name __dyld_get_image_vmaddr_slide __dyld_image_count
  __exit __NSGetArgc __NSGetArgv __NSGetEnviron __NSGetExecutablePath
  __tlv_atexit __tlv_bootstrap _tlv_bootstrap
  __Unwind_Backtrace __Unwind_DeleteException __Unwind_GetDataRelBase __Unwind_GetIP
  __Unwind_GetIPInfo __Unwind_GetLanguageSpecificData __Unwind_GetRegionStart
  __Unwind_GetTextRelBase __Unwind_RaiseException __Unwind_Resume __Unwind_SetGR __Unwind_SetIP
  _abort _accept _atoi _bind _bsearch _bzero _calloc _CCRandomGenerateBytes _chdir _chmod _chroot
  _clock_gettime _clonefile _close '_close$NOCANCEL' _closedir _confstr _connect _copyfile _dirfd
  _dispatch_release _dispatch_semaphore_create _dispatch_semaphore_signal _dispatch_semaphore_wait
  _dispatch_time _dladdr _dlclose _dlerror _dlopen _dlsym _dup _dup2 _execvp _exit _fchmod _fcntl
  _fcopyfile _fdopendir '_fdopendir$INODE64' _fflush _flock _fmod _fmodf _fork _fprintf _free
  _freeaddrinfo _fstat '_fstat$INODE64' _fstatat _fsync _ftruncate _futimens _gai_strerror
  _getaddrinfo _getattrlist _getcwd _getegid _getentropy _getenv _geteuid _getgid _gethostname
  _getpeername _getpgid _getpid _getppid _getpwuid_r _getsockname _getsockopt _gettimeofday
  _getuid _gmtime_r _ioctl _isatty _kevent _kevent64 _kill _kqueue _linkat _listen _localtime_r
  _lseek _lstat '_lstat$INODE64' _mach_absolute_time _mach_timebase_info _malloc _memchr _memcmp
  _memcpy _memmove _memset _memset_pattern16 _mkdir _mkdirat _mmap _mprotect _munmap _nanosleep
  _open _openat _opendir '_opendir$INODE64' _pause _pipe _poll _posix_memalign
  _posix_spawn_file_actions_adddup2 _posix_spawn_file_actions_destroy
  _posix_spawn_file_actions_init _posix_spawnattr_destroy _posix_spawnattr_init
  _posix_spawnattr_setflags _posix_spawnattr_setpgroup _posix_spawnattr_setsigdefault
  _posix_spawnp _pread _preadv _printf _proc_pidinfo _proc_pidpath _pthread_attr_destroy
  _pthread_attr_init _pthread_attr_setstacksize _pthread_cond_broadcast _pthread_cond_destroy
  _pthread_cond_init _pthread_cond_signal _pthread_cond_timedwait_relative_np _pthread_cond_wait
  _pthread_create _pthread_detach _pthread_get_stackaddr_np _pthread_get_stacksize_np
  _pthread_getspecific _pthread_join _pthread_key_create _pthread_key_delete _pthread_kill
  _pthread_mutex_destroy _pthread_mutex_init _pthread_mutex_lock _pthread_mutex_trylock
  _pthread_mutex_unlock _pthread_mutexattr_destroy _pthread_mutexattr_init
  _pthread_mutexattr_settype _pthread_once _pthread_rwlock_destroy _pthread_rwlock_init
  _pthread_rwlock_rdlock _pthread_rwlock_tryrdlock _pthread_rwlock_trywrlock
  _pthread_rwlock_unlock _pthread_rwlock_wrlock _pthread_self _pthread_setname_np
  _pthread_setspecific _pthread_threadid_np _putenv _puts _pwrite _pwritev _qsort _read _readdir
  '_readdir$INODE64' _readlink _readv _realloc '_realpath$DARWIN_EXTSN' _recv _recvfrom _recvmsg
  _rename _renameat _rmdir _sched_yield _select _send _sendmsg _sendto _setattrlist _setenv
  _setgid _setgroups _setpgid _setsid _setsockopt _setuid _shutdown _sigaction _sigaddset
  _sigaltstack _sigemptyset _signal _sleep _snprintf _socket _socketpair _stat '_stat$INODE64'
  _strchr _strcmp _strcpy _strerror _strerror_r _strlen _strncmp _strncpy _strrchr _strtol
  _strtoll _strtoul _strtoull _symlink _sysconf _sysctl _sysctlbyname _time _uname _unlink
  _unlinkat _unsetenv _usleep _utimensat _vsnprintf _waitpid _write _writev dyld_stub_binder
)

SYMS_CSV="$(
  {
    printf '%s\n' "${BASE_SYMS[@]}"
    for dir in "${ARM_LIBDIR}" "${X64_LIBDIR}"; do
      for rlib in "${dir}"/libstd-*.rlib "${dir}"/libtest-*.rlib "${dir}"/libpanic_unwind-*.rlib "${dir}"/libunwind-*.rlib; do
        [[ -f "${rlib}" ]] || continue
        "${LLVM_OBJDUMP_BIN}" --syms "${rlib}" 2>/dev/null | awk '/\*UND\*/ {print $NF}' || true
      done
    done
  } |
    grep -E '^(_[A-Za-z0-9_$]+|dyld_stub_binder)$' |
    grep -Ev '^_?_?(rust_|ZN|RN)|^_main$|^_CF|^_kCF|^___(u?div|u?mod|mul|ash|lsh|ucmp|cmp|float|fix|powi|absv|addv|subv|mulv|negv|clz|ctz|ffs|parity|popcount|bswap)' |
    LC_ALL=C sort -u |
    awk '{printf "%s'\''%s'\''", (NR==1 ? "" : ", "), $0}'
)"

cat > "${SDK_DIR}/usr/lib/libSystem.B.tbd" <<EOF
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
current-version: 1336
compatibility-version: 1
exports:
  - targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]
    symbols:         [ ${SYMS_CSV} ]
...
EOF

for alias in libSystem.tbd libc.tbd libm.tbd; do
  cp "${SDK_DIR}/usr/lib/libSystem.B.tbd" "${SDK_DIR}/usr/lib/${alias}"
done

cat > "${BIN_DIR}/cc-aarch64-apple-darwin" <<EOF
#!/usr/bin/env bash
exec "${CLANG_BIN}" --target=arm64-apple-macosx11.0 -isysroot "${SDK_DIR}" "\$@"
EOF

cat > "${BIN_DIR}/cc-x86_64-apple-darwin" <<EOF
#!/usr/bin/env bash
exec "${CLANG_BIN}" --target=x86_64-apple-macosx11.0 -isysroot "${SDK_DIR}" "\$@"
EOF

chmod 755 "${BIN_DIR}/cc-aarch64-apple-darwin" "${BIN_DIR}/cc-x86_64-apple-darwin"

# Smoke-тест компиляции, Mach-O линковки и lipo обоих срезов до запуска Cargo.
cat > "${BASE_DIR}/smoke.c" <<'EOF'
extern int CFPreferencesSynchronize(const void *, const void *, const void *);
int main(void) { return 0; }
EOF
for pair in "arm64:arm64-apple-macosx11.0" "x86_64:x86_64-apple-macosx11.0"; do
  arch="${pair%%:*}"
  triple="${pair#*:}"
  "${CLANG_BIN}" "--target=${triple}" -isysroot "${SDK_DIR}" "--ld-path=${LD64_BIN}" \
    -Wl,-adhoc_codesign -Wl,-dead_strip -nodefaultlibs \
    -framework CoreFoundation -liconv -lSystem -lc -lm \
    -arch "${arch}" "-mmacosx-version-min=11.0.0" \
    "${BASE_DIR}/smoke.c" -o "${BASE_DIR}/smoke-${arch}"
done
"${LLVM_LIPO_BIN}" -create \
  -segalign x86_64 4000 \
  -segalign arm64 4000 \
  "${BASE_DIR}/smoke-arm64" \
  "${BASE_DIR}/smoke-x86_64" \
  -output "${BASE_DIR}/smoke-universal"
rm -f "${BASE_DIR}/smoke.c" "${BASE_DIR}/smoke-arm64" "${BASE_DIR}/smoke-x86_64" "${BASE_DIR}/smoke-universal"

COMMON_LINK_ARGS="-C link-arg=-isysroot -C link-arg=${SDK_DIR} -C link-arg=--ld-path=${LD64_BIN} -C link-arg=-Wl,-adhoc_codesign"

if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    echo "SDKROOT=${SDK_DIR}"
    echo "MACOSX_DEPLOYMENT_TARGET=11.0"
    echo "CC_aarch64_apple_darwin=${BIN_DIR}/cc-aarch64-apple-darwin"
    echo "AR_aarch64_apple_darwin=${LLVM_AR_BIN}"
    echo "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=${CLANG_BIN}"
    echo "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS=-C link-arg=--target=arm64-apple-macosx11.0 ${COMMON_LINK_ARGS}"
    echo "CC_x86_64_apple_darwin=${BIN_DIR}/cc-x86_64-apple-darwin"
    echo "AR_x86_64_apple_darwin=${LLVM_AR_BIN}"
    echo "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER=${CLANG_BIN}"
    echo "CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS=-C link-arg=--target=x86_64-apple-macosx11.0 ${COMMON_LINK_ARGS}"
  } >> "${GITHUB_ENV}"
fi
