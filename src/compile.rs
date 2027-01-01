//! compiles the generated C into a shared lib for hosts or a static one programs link in
//! one compiler per core as long as memory holds out

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Condvar, Mutex};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// floats must round exactly like the interpreter, so nothing gets fused into a multiply add
const FLAGS: &[&str] = &["-O2", "-ffp-contract=off", "-fno-math-errno", "-w"];
/// stuff that only matters for ELF and Mach O, windows compilers refuse or ignore it
const UNIX_FLAGS: &[&str] = &["-fPIC", "-fvisibility=hidden"];

/// the code reaches memory thru a view of the guest's instead of page tables, see recomp_abi::view
const VIEW_FLAGS: &[&str] = &["-DRECOMP_VIEW"];

/// gcc collects garbage way less often on a box w/ lots of RAM, then one generated file peaked at 7.8 GB instead of 4.8
const GCC_FLAGS: &[&str] = &["--param", "ggc-min-expand=20", "--param", "ggc-min-heapsize=65536"];

/// what zig cc links in on its own and the generated code calls now and then, for when its clang and lld get called straight
/// the stack probe keeps every register, rax holds how much stack the func wants
const ZIG_HELPERS: &str = r#"#include <stddef.h>

void *memcpy(void *to, const void *from, size_t n) {
    void *start = to;
    __asm__ volatile("rep movsb" : "+D"(to), "+S"(from), "+c"(n) : : "memory");
    return start;
}

void *memset(void *to, int value, size_t n) {
    void *start = to;
    __asm__ volatile("rep stosb" : "+D"(to), "+c"(n) : "a"(value) : "memory");
    return start;
}

void *memmove(void *to, const void *from, size_t n) {
    unsigned char *t = to;
    const unsigned char *f = from;
    if (t <= f || t >= f + n) return memcpy(to, from, n);
    while (n--) t[n] = f[n];
    return to;
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; i++)
        if (x[i] != y[i]) return x[i] - y[i];
    return 0;
}

__asm__(
    ".globl ___chkstk_ms\n"
    "___chkstk_ms:\n"
    "    push %rcx\n"
    "    push %rax\n"
    "    lea 24(%rsp), %rcx\n"
    "    cmp $0x1000, %rax\n"
    "    jb 2f\n"
    "1:\n"
    "    sub $0x1000, %rcx\n"
    "    testb $0, (%rcx)\n"
    "    sub $0x1000, %rax\n"
    "    cmp $0x1000, %rax\n"
    "    ja 1b\n"
    "2:\n"
    "    sub %rax, %rcx\n"
    "    testb $0, (%rcx)\n"
    "    pop %rax\n"
    "    pop %rcx\n"
    "    ret\n");
"#;

/// roughly how many bytes a compiler peaks at per byte of generated C, gcc 16 w/ a whole file of funcs in memory took ~450 for a 2.9 MB one
const MEMORY_PER_BYTE: u64 = 600;

/// memory to leave for everything else
const RESERVE: u64 = 1 << 30;

/// what progress hears after each file (done, total), answers whether to go on
pub type Progress<'a> = &'a (dyn Fn(usize, usize) -> bool + Sync);

/// a C compiler, the program plus args that go first (none for gcc, cc for zig, whose compiler is zig cc)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiler {
    pub program: PathBuf,
    pub leading: Vec<String>,
    /// it's zig's clang w/o zig cc around it, so zig's lld has to do the linking
    straight: bool,
}

impl Compiler {
    pub fn new(program: impl Into<PathBuf>, leading: &[&str]) -> Compiler {
        Compiler { program: program.into(), leading: leading.iter().map(|arg| arg.to_string()).collect(), straight: false }
    }

    /// whatever CC names, else the first usual one that runs
    /// on windows MinGW's gcc comes first, it links a DLL w/ nothing else installed
    pub fn find() -> Option<Compiler> {
        if let Some(named) = std::env::var("CC").ok().filter(|named| !named.trim().is_empty()) {
            return Some(Compiler::named(&named));
        }
        let compilers: &[&str] = if cfg!(windows) { &["gcc", "clang", "cc"] } else { &["cc", "gcc", "clang"] };
        compilers.iter().map(|name| Compiler::new(name, &[])).find(Compiler::runs)
    }

    /// what CC holds, a program or a program plus leading args split by spaces, like zig cc
    fn named(value: &str) -> Compiler {
        if Path::new(value).exists() {
            return Compiler::new(value, &[]);
        }
        let mut words = value.split_whitespace();
        let program = words.next().unwrap_or(value);
        Compiler::new(program, &words.collect::<Vec<_>>())
    }

    /// the clang inside zig called straight, w/ the headers zig cc would give it, none when this isn't a windows zig cc
    fn straight(&self) -> Option<Compiler> {
        let lib = self.program.parent()?.join("lib");
        let headers = [lib.join("include"), lib.join("libc").join("include").join("any-windows-any")];
        if !cfg!(all(windows, target_arch = "x86_64")) || self.leading != ["cc"] || !headers.iter().all(|dir| dir.is_dir()) {
            return None;
        }
        let [own, mingw] = headers.map(|dir| dir.display().to_string());
        let leading = ["clang", "-target", "x86_64-windows-gnu", "-nostdinc", "-isystem", &own, "-isystem", &mingw];
        Some(Compiler { straight: true, ..Compiler::new(&self.program, &leading) })
    }

    /// does it get an object out of a file, running isn't enough bc zig cc locks its cache and wine can't
    fn compiles(&self) -> bool {
        static TRIES: AtomicUsize = AtomicUsize::new(0);
        let name = format!("3dsrecomp-cc-{}-{}", std::process::id(), TRIES.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().join(name);
        let (source, object) = (dir.join("probe.c"), dir.join("probe.o"));
        let made = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&source, "int probe;\n")).is_ok()
            && self.command().arg("-c").arg(&source).arg("-o").arg(&object).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
            && object.is_file();
        let _ = std::fs::remove_dir_all(&dir);
        made
    }

    /// does it run, asked for its version
    pub fn runs(&self) -> bool {
        self.command().arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
    }

    /// a command that runs it, leading args included
    fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.leading);
        command
    }

    /// is it gcc, the others refuse its garbage options
    fn is_gcc(&self) -> bool {
        let output = self.command().arg("--version").output();
        output.is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("Free Software Foundation"))
    }

    /// how it's called, for messages
    pub fn describe(&self) -> String {
        std::iter::once(self.program.display().to_string()).chain(self.leading.iter().cloned()).collect::<Vec<_>>().join(" ")
    }
}

/// makes command run below normal priority so a game being played keeps the cpu while it compiles
#[cfg(unix)]
fn lower(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // safe bc setpriority is fine to call between fork and exec
    unsafe {
        command.pre_exec(|| {
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
            Ok(())
        });
    }
}

#[cfg(windows)]
fn lower(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
    command.creation_flags(BELOW_NORMAL_PRIORITY_CLASS);
}

#[cfg(not(any(unix, windows)))]
fn lower(_: &mut Command) {}

/// memory the system can spare, MemAvailable on linux and free physical memory on windows, or none if it can't tell
fn spare_memory() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let info = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = info.lines().find(|line| line.starts_with("MemAvailable:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kib * 1024)
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatus {
            length: u32,
            load: u32,
            total_physical: u64,
            available_physical: u64,
            total_page_file: u64,
            available_page_file: u64,
            total_virtual: u64,
            available_virtual: u64,
            available_extended_virtual: u64,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalMemoryStatusEx(status: *mut MemoryStatus) -> i32;
        }
        // safe bc the struct is MEMORYSTATUSEX w/ its length filled in
        unsafe {
            let mut status: MemoryStatus = std::mem::zeroed();
            status.length = std::mem::size_of::<MemoryStatus>() as u32;
            (GlobalMemoryStatusEx(&mut status) != 0).then_some(status.available_physical)
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    None
}

/// the compiler to build with, the given one or else whatever find() picks, if it runs
pub fn check(given: Option<&Compiler>) -> Result<Compiler, String> {
    let compiler = given.cloned().or_else(Compiler::find);
    if let Some(compiler) = compiler.as_ref().filter(|compiler| compiler.runs()) {
        let straight = compiler.straight().filter(|straight| !compiler.compiles() && straight.compiles());
        return Ok(straight.unwrap_or_else(|| compiler.clone()));
    }
    let name = compiler.map(|compiler| compiler.describe()).unwrap_or_else(|| if cfg!(windows) { "gcc" } else { "cc" }.to_owned());
    let suggestion = if cfg!(windows) {
        "install MinGW-w64's gcc, from MSYS2 or WinLibs, or LLVM's clang"
    } else {
        "install one such as gcc or clang"
    };
    Err(format!("there is no C compiler ({name}), {suggestion}, or name it in CC"))
}

/// do libs built here reach memory thru a view, when this computer can and RECOMP_VIEW isn't 0
pub fn views() -> bool {
    std::env::var("RECOMP_VIEW").map_or(true, |value| value != "0") && recomp_abi::view::works()
}

/// compiles sources (names inside dir) and links them into library, telling progress after each one
/// it's for this computer, its code may not run on another
/// in the background compilers run below normal priority and leave a core
pub fn compile(
    compiler: &Compiler,
    dir: &Path,
    sources: &[String],
    library: &Path,
    progress: Progress,
    background: bool,
) -> Result<(), String> {
    compile_as(compiler, dir, sources, library, views(), progress, background)
}

/// compile, w/ the code reaching memory thru a view or page tables
pub(crate) fn compile_as(
    compiler: &Compiler,
    dir: &Path,
    sources: &[String],
    library: &Path,
    view: bool,
    progress: Progress,
    background: bool,
) -> Result<(), String> {
    shared(compiler, &objects(compiler, dir, sources, view, progress, background)?, library)
}

/// compiles sources (names inside dir) each into an object next to it, stopping when progress says so
/// view says how the code reaches memory, page tables (when false) work anywhere
/// a compiler starts once spare memory holds what it'll likely take, and one always runs
/// so a low memory box builds slower instead of going oom
pub fn objects(
    compiler: &Compiler,
    dir: &Path,
    sources: &[String],
    view: bool,
    progress: Progress,
    background: bool,
) -> Result<Vec<PathBuf>, String> {
    let gcc = compiler.is_gcc();
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let jobs = if background { cores.saturating_sub(1).max(1) } else { cores };
    let budget = spare_memory().map(|spare| spare.saturating_sub(RESERVE));
    let needs: Vec<u64> =
        sources.iter().map(|source| std::fs::metadata(dir.join(source)).map_or(0, |m| m.len()) * MEMORY_PER_BYTE).collect();
    // biggest first, so none of them starts last and holds the others up
    let mut order: Vec<usize> = (0..sources.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(needs[i]));

    // next in order to start, plus memory and compilers in use
    let state = Mutex::new((0usize, 0u64, 0usize));
    let freed = Condvar::new();
    let done = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    let failures = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| loop {
                let index = {
                    let mut state = state.lock().unwrap();
                    loop {
                        let (next, using, running) = *state;
                        if stopped.load(Ordering::Relaxed) || next == order.len() {
                            break None;
                        }
                        let index = order[next];
                        if running == 0 || budget.is_none_or(|budget| using + needs[index] <= budget) {
                            *state = (next + 1, using + needs[index], running + 1);
                            break Some(index);
                        }
                        state = freed.wait(state).unwrap();
                    }
                };
                let Some(index) = index else { break };
                let source = &sources[index];
                let path = dir.join(source);
                let mut command = compiler.command();
                if background {
                    lower(&mut command);
                }
                let status = command
                    .args(FLAGS)
                    .args(if view { VIEW_FLAGS } else { &[] })
                    .args(if gcc { GCC_FLAGS } else { &[] })
                    .args(if cfg!(windows) { &[][..] } else { UNIX_FLAGS })
                    .arg("-I")
                    .arg(dir)
                    .arg("-c")
                    .arg(&path)
                    .arg("-o")
                    .arg(path.with_extension("o"))
                    .status();
                if !status.is_ok_and(|s| s.success()) {
                    failures.lock().unwrap().push(source.clone());
                }
                if !progress(done.fetch_add(1, Ordering::Relaxed) + 1, sources.len()) {
                    stopped.store(true, Ordering::Relaxed);
                }
                let mut state = state.lock().unwrap();
                state.1 -= needs[index];
                state.2 -= 1;
                freed.notify_all();
            });
        }
    });
    if stopped.into_inner() {
        return Err("stopped".to_owned());
    }
    let failures = failures.into_inner().unwrap();
    if !failures.is_empty() {
        return Err(format!("{} failed to compile, {}", failures.len(), failures.join(" ")));
    }
    Ok(sources.iter().map(|source| dir.join(source).with_extension("o")).collect())
}

/// links objects into a shared lib, on windows gcc's runtime goes in too so the DLL needs no buddies
pub fn shared(compiler: &Compiler, objects: &[PathBuf], library: &Path) -> Result<(), String> {
    if compiler.straight {
        return linked_by_zig(compiler, objects, library);
    }
    let mut command = compiler.command();
    if cfg!(windows) && compiler.is_gcc() {
        command.arg("-static-libgcc");
    }
    let library = std::path::absolute(library).map_err(|e| format!("linking failed, {e}"))?;
    let objects = from_folder(&mut command, objects);
    finished(command.arg("-shared").arg("-o").arg(library).args(objects).status(), "linking")
}

/// links w/ the lld inside zig, helpers included, a DLL that asks nothing of any other
fn linked_by_zig(compiler: &Compiler, objects: &[PathBuf], library: &Path) -> Result<(), String> {
    let library = std::path::absolute(library).map_err(|e| format!("linking failed, {e}"))?;
    let (source, helpers) = (library.with_extension("helpers.c"), library.with_extension("helpers.o"));
    std::fs::write(&source, ZIG_HELPERS).map_err(|e| format!("could not write {}, {e}", source.display()))?;
    let mut command = compiler.command();
    let made = command.args(["-O2", "-ffreestanding", "-fno-builtin", "-c"]).arg(&source).arg("-o").arg(&helpers).status();
    finished(made, "compiling the helpers")?;
    let mut command = Command::new(&compiler.program);
    let objects = from_folder(&mut command, objects);
    let out = |path: &Path| [std::ffi::OsStr::new("/out:"), path.as_os_str()].into_iter().collect::<std::ffi::OsString>();
    command.args(["lld-link", "/dll", "/noentry", "/noimplib", "/nodefaultlib"]).arg(out(&library)).args(objects).arg(&helpers);
    finished(command.status(), "linking")
}

/// runs command in the folder the objects are all in and names them from there, full paths when they're not in one
/// a windows command line holds 32767 chars, which the full paths of MH3U's or Pokemon Sun's 600 objects blow past
fn from_folder(command: &mut Command, objects: &[PathBuf]) -> Vec<PathBuf> {
    let folder = objects.first().and_then(|object| object.parent()).filter(|folder| !folder.as_os_str().is_empty());
    match folder.filter(|folder| objects.iter().all(|object| object.parent() == Some(*folder))) {
        Some(folder) => {
            command.current_dir(folder);
            objects.iter().map(|object| object.file_name().map_or_else(|| object.clone(), PathBuf::from)).collect()
        }
        None => objects.to_vec(),
    }
}

/// what a tool's run came to, an error saying why when it failed
fn finished(status: std::io::Result<ExitStatus>, what: &str) -> Result<(), String> {
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{what} failed, {status}")),
        Err(error) => Err(format!("{what} failed, {error}")),
    }
}

/// puts objects into a static lib
pub fn archive(objects: &[PathBuf], library: &Path) -> Result<(), String> {
    // ar adds to what's there, which could hold objects no longer built
    if library.exists() {
        std::fs::remove_file(library).map_err(|e| format!("could not replace {}, {e}", library.display()))?;
    }
    let ar = std::env::var("AR")
        .ok()
        .filter(|name| !name.is_empty())
        .or_else(|| ["ar", "llvm-ar"].into_iter().find(|tool| Compiler::new(tool, &[]).runs()).map(str::to_owned))
        .unwrap_or_else(|| "ar".to_owned());
    let library = std::path::absolute(library).map_err(|e| format!("archiving failed, {e}"))?;
    let mut command = Command::new(&ar);
    let objects = from_folder(&mut command, objects);
    finished(command.arg("rcs").arg(library).args(objects).status(), "archiving")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cc_names_a_program_and_what_goes_before_the_rest() {
        assert_eq!(Compiler::named("zig cc"), Compiler::new("zig", &["cc"]));
        assert_eq!(Compiler::named("gcc"), Compiler::new("gcc", &[]));
        // a program that's there stays whole, spaces and all
        let dir = std::env::temp_dir().join(format!("3dsrecomp cc {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("my cc");
        std::fs::write(&program, b"").unwrap();
        assert_eq!(Compiler::named(program.to_str().unwrap()), Compiler::new(&program, &[]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// only a windows zig cc w/ its headers next to it has a clang to call straight
    #[test]
    fn a_zig_cc_w_its_headers_can_go_straight_to_its_clang() {
        let dir = std::env::temp_dir().join(format!("3dsrecomp-zig-{}", std::process::id()));
        for headers in ["lib/include", "lib/libc/include/any-windows-any"] {
            std::fs::create_dir_all(dir.join(headers)).unwrap();
        }
        let zig = dir.join("zig.exe");
        let straight = Compiler::new(&zig, &["cc"]).straight();
        assert_eq!(straight.is_some(), cfg!(all(windows, target_arch = "x86_64")));
        if let Some(straight) = straight {
            assert!(straight.straight && straight.leading[0] == "clang" && straight.leading.contains(&"-nostdinc".to_owned()));
        }
        assert_eq!(Compiler::new(&zig, &[]).straight(), None);
        assert_eq!(Compiler::new("zig", &["cc"]).straight(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// what stands in for zig's own runtime compiles
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_helpers_compile() {
        let Some(compiler) = Compiler::find() else { return };
        let dir = std::env::temp_dir().join(format!("3dsrecomp-helpers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("helpers.c"), ZIG_HELPERS).unwrap();
        let args = ["-O2", "-ffreestanding", "-fno-builtin", "-c", "helpers.c", "-o", "helpers.o"];
        assert!(compiler.command().args(args).current_dir(&dir).status().unwrap().success());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// a big game's objects link however long their paths are, on windows too (32767 char command lines lol)
    #[test]
    fn objects_link_however_long_their_paths_are() {
        let Some(compiler) = Compiler::find() else { return };
        let folder = format!("3dsrecomp {}{}", "a folder with a long name ".repeat(3), std::process::id());
        let dir = std::env::temp_dir().join(folder);
        std::fs::create_dir_all(&dir).unwrap();
        let sources: Vec<String> = (0..400).map(|i| format!("code{i:03}.c")).collect();
        for (i, source) in sources.iter().enumerate() {
            std::fs::write(dir.join(source), format!("int f{i}(void) {{ return {i}; }}\n")).unwrap();
        }
        let length: usize = sources.iter().map(|source| dir.join(source).with_extension("o").as_os_str().len() + 1).sum();
        assert!(length > 32_767, "the whole paths would not fit on a command line on Windows");
        let library = dir.join(if cfg!(windows) { "many.dll" } else { "libmany.so" });
        compile(&compiler, &dir, &sources, &library, &|_, _| true, false).unwrap();
        assert!(library.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_compiler_that_does_not_run_is_turned_down() {
        let error = check(Some(&Compiler::new("/nowhere/cc", &[]))).unwrap_err();
        assert!(error.starts_with("there is no C compiler (/nowhere/cc)"), "{error}");
    }
}
