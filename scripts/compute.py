"""Per-machine settings, saved in cct_settings.json at the repository root
(git-ignored).

Compute: how many worker processes the toolkit's searches may use, and at
what priority, so a long search does not make the computer unusable. It is
chosen at launch (Enter keeps the saved one) and can be changed from the menu
(92 Compute Settings, or P). Every parallel search asks ``workers()`` for its
process count.

Language: the language of the plaintext, which the tools that use the
default n-gram model score against (ngram_scoring.default_ngram_path). At
launch ``startup_prompt`` applies the saved language, English when none is
saved or the saved name is not available, and it replaces any CCT_LANGUAGE
value inherited from the shell. Menu key L changes it (``choose_language``).
"""
import json
import os
import platform

from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner, option, width

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS_PATH = os.path.join(ROOT, "cct_settings.json")
PRIORITIES = {"low": "Below normal: other programs stay responsive (recommended)",
              "normal": "Normal: searches compete equally with other programs"}
_cache = {}


# ---------------------------------------------------------------- hardware

def available_cpus() -> int:
    """Logical CPUs this process may run on (respects affinity limits)."""
    if hasattr(os, "process_cpu_count"):
        count = os.process_cpu_count()
    elif hasattr(os, "sched_getaffinity"):
        count = len(os.sched_getaffinity(0))
    else:
        count = os.cpu_count()
    return max(1, count or 1)


def memory() -> tuple:
    """(total bytes, available bytes), or (None, None) if unknown."""
    if os.name == "nt":
        import ctypes

        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                        ("available", ctypes.c_ulonglong), ("page_total", ctypes.c_ulonglong),
                        ("page_available", ctypes.c_ulonglong), ("virtual_total", ctypes.c_ulonglong),
                        ("virtual_available", ctypes.c_ulonglong), ("extended", ctypes.c_ulonglong)]
        status = MemoryStatus()
        status.length = ctypes.sizeof(MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return status.total, status.available
        return None, None
    try:
        page = os.sysconf("SC_PAGE_SIZE")
        return page * os.sysconf("SC_PHYS_PAGES"), page * os.sysconf("SC_AVPHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        return None, None


def cpu_name() -> str:
    name = platform.processor() or platform.machine()
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                name = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        except OSError:
            pass
    return name


def load_average():
    """1-minute load average (POSIX), or None (Windows has no standard-library equivalent)."""
    try:
        return os.getloadavg()[0]
    except (AttributeError, OSError):
        return None


def presets(cpus=None) -> dict:
    cpus = cpus or available_cpus()
    return {
        "light": max(1, cpus // 4),
        "balanced": max(1, cpus // 2),
        "heavy": max(1, cpus - 2),
    }


# ---------------------------------------------------------------- settings

def load() -> dict:
    if "settings" not in _cache:
        try:
            with open(SETTINGS_PATH, encoding="utf-8") as handle:
                _cache["settings"] = json.load(handle)
        except (OSError, ValueError):
            _cache["settings"] = {}
    return _cache["settings"]


def save(settings: dict):
    _cache["settings"] = dict(settings)
    with open(SETTINGS_PATH, "w", encoding="utf-8") as handle:
        json.dump(settings, handle, indent=2)


def workers(jobs=None) -> int:
    """Worker processes a parallel search may use: the saved setting (default:
    half the CPUs), never more than the CPUs available or the number of jobs."""
    cpus = available_cpus()
    chosen = load().get("workers") or presets(cpus)["balanced"]
    chosen = max(1, min(int(chosen), cpus))
    return max(1, min(chosen, jobs)) if jobs else chosen


def run_jobs(function, jobs, report=lambda results: None) -> list:
    """[function(job)] in job order, computed in workers() processes.
    ``report(results so far)`` is called after each job. Ctrl+C ends the search
    with the results there are: the running jobs end too (the C engines'
    wrappers return their best key so far) and the others are not started. Jobs
    are handed over one per worker, as a pool cannot cancel one it has queued,
    and one worker is a process too: here the wrapper would take the Ctrl+C for
    its own run and the next run would start."""
    from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
    count, results, futures, running = workers(len(jobs)), [], [], set()
    with ProcessPoolExecutor(max_workers=count) as pool:
        try:
            while len(results) < len(jobs):
                while len(running) < count and len(futures) < len(jobs):
                    futures.append(pool.submit(function, jobs[len(futures)]))
                    running.add(futures[-1])
                # a short timeout: on Windows, Ctrl+C is only seen between waits
                finished, running = wait(running, timeout=0.25, return_when=FIRST_COMPLETED)
                for future in finished:
                    results.append(future.result())
                    report(results)
        except KeyboardInterrupt:
            print(f"\n{YELLOW}Interrupted; showing the best result so far.{RESET}")
    return [future.result() for future in futures if not future.exception()]


def apply_priority(priority=None):
    """Set this process's priority. Child processes started afterwards (the
    search workers) inherit 'below normal' on Windows and the nice value on POSIX."""
    priority = priority or load().get("priority", "low")
    if priority != "low":
        return
    try:
        if os.name == "nt":
            import ctypes
            BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
            kernel32 = ctypes.windll.kernel32
            # Declare the handle type: without it ctypes truncates the 64-bit
            # pseudo-handle and the call silently fails.
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            kernel32.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            kernel32.SetPriorityClass.restype = ctypes.c_int
            kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS)
        elif not _cache.get("niced"):
            os.nice(5)
            _cache["niced"] = True
    except (OSError, AttributeError):
        pass


# ---------------------------------------------------------------- language

def saved_language() -> str:
    """The language saved for this machine: 'english' when none is saved or
    the saved name is not one of ngram_scoring.languages()."""
    import ngram_scoring
    name = load().get("language")
    name = name.strip().lower() if isinstance(name, str) else ""
    return name if name in ngram_scoring.languages() else "english"


def apply_language(name=None) -> str:
    """Make ``name`` (default: the saved language) the session language and
    return it. ngram_scoring.set_language stores it in the CCT_LANGUAGE
    environment variable, which worker processes started afterwards inherit.
    Raises ValueError for a name that is not an available language."""
    import ngram_scoring
    ngram_scoring.set_language(saved_language() if name is None else name)
    return ngram_scoring.current_language()


def save_language(name) -> str:
    """Apply ``name`` and save it for this machine, keeping the other settings.
    Returns the language; raises ValueError (nothing applied or saved) for an
    unknown name and OSError when the file cannot be written."""
    name = apply_language(name)
    settings = dict(load())
    settings["language"] = name
    save(settings)
    return name


def choose_language():
    """Menu key L: list the languages and apply and save the one chosen.
    Returns the chosen language, or None when Enter keeps the current one."""
    import ngram_scoring
    names = ngram_scoring.languages()
    current = ngram_scoring.current_language()
    banner("Language", "The language of the plaintext")
    print(f"\n  {GREY}Tools that use the default n-gram model score candidates against this\n"
          f"  language. English is the default and the only language with 2-, 3-, 4- and\n"
          f"  6-gram models; the others have a 5-gram model (N-grams/Languages). The\n"
          f"  choice is saved for this machine.{RESET}\n")
    cell = max(len(name) for name in names) + 2
    per_row = max(1, (width() - 2) // (cell + 5))
    cells = [f"{YELLOW}[{number:>2}]{RESET} {GREEN if name == current else ''}{name.capitalize():<{cell}}{RESET}"
             for number, name in enumerate(names, 1)]
    for start in range(0, len(cells), per_row):
        print("  " + "".join(cells[start:start + per_row]))
    print(f"\n  Current: {GREEN}{current.capitalize()}{RESET}")
    while True:
        answer = input(f"Language number or name (Enter = keep {current.capitalize()}): ").strip().lower()
        if not answer:
            return None
        if answer.isdecimal():
            chosen = names[int(answer) - 1] if 1 <= int(answer) <= len(names) else None
        else:
            matches = [name for name in names if name.startswith(answer)]
            chosen = answer if answer in names else matches[0] if len(matches) == 1 else None
        if chosen:
            break
        print(f"{YELLOW}Type a number from 1 to {len(names)}, or a language name.{RESET}")
    try:
        save_language(chosen)
    except OSError as error:
        print(f"{YELLOW}{chosen.capitalize()} applies to this session only: the setting could not be saved "
              f"({error}).{RESET}")
    else:
        print(f"{GREEN}Language: {chosen.capitalize()} (saved for this machine).{RESET}")
    return chosen


# ---------------------------------------------------------------- screens

def _gb(value):
    return f"{value / 1024 ** 3:.1f} GB" if value else "unknown"


def describe_hardware():
    cpus, logical = available_cpus(), os.cpu_count() or 0
    total, free = memory()
    load = load_average()
    print(f"  {BOLD}CPU{RESET}        {cpu_name()}")
    print(f"  {BOLD}Threads{RESET}    {YELLOW}{cpus}{RESET} available to the toolkit"
          f"{f' ({logical} logical in the machine)' if logical and logical != cpus else ''}")
    print(f"  {BOLD}Memory{RESET}     {_gb(free)} free of {_gb(total)}")
    if load is not None:
        print(f"  {BOLD}Load{RESET}       {load:.1f} (1-minute average: about how many threads are busy now)")
    try:
        import native
        if native.available():
            from native import gpu
            for line in gpu.describe():
                print(f"  {BOLD}GPU{RESET}        {line}")
    except Exception:
        pass


def configure(first_time=False):
    """Interactive choice of worker count and priority. Returns the settings."""
    settings = dict(load())
    cpus = available_cpus()
    options = presets(cpus)
    total, free = memory()
    print()
    describe_hardware()
    current = workers()
    print(f"\n  {GREY}Searches run several independent processes at once; each one uses a whole CPU thread "
          f"while it runs.\n  Using every thread makes the computer sluggish for anything else. All workers "
          f"share one\n  n-gram table in memory (about 12 MB for the default 5-grams, 300 MB for "
          f"6-grams).{RESET}\n")
    option(1, f"Light     {options['light']:>3} worker(s)", "(the computer stays fully usable)")
    option(2, f"Balanced  {options['balanced']:>3} worker(s)", "(default)")
    option(3, f"Heavy     {options['heavy']:>3} worker(s)", "(fastest; leaves 2 threads for everything else)")
    option(4, "Custom", f"(1-{cpus})")
    keep = "" if first_time and "workers" not in settings else f", Enter = keep {current}"
    choice = input(f"Workers{keep}: ").strip()
    if choice in ("1", "2", "3"):
        settings["workers"] = options[("light", "balanced", "heavy")[int(choice) - 1]]
    elif choice == "4":
        text = input(f"Number of workers (1-{cpus}): ").strip()
        if text.isdecimal() and 1 <= int(text) <= cpus:
            settings["workers"] = int(text)
        else:
            print(f"{RED}Not a number from 1 to {cpus}; keeping {current}.{RESET}")
            settings["workers"] = current
    elif choice.isdecimal() and 1 <= int(choice) <= cpus:
        settings["workers"] = int(choice)
    else:
        settings["workers"] = current
    if total and free:
        need = settings["workers"] * 12 * 1024 ** 2
        if need > free * 0.8:
            print(f"{YELLOW}{settings['workers']} workers need about {_gb(need)} for 5-gram tables; only "
                  f"{_gb(free)} is free.{RESET}")
    priority = settings.get("priority", "low")
    print()
    for key, text in PRIORITIES.items():
        option("L" if key == "low" else "N", text, "(current)" if key == priority else "")
    answer = input(f"Priority (Enter = keep {priority}): ").strip().lower()
    settings["priority"] = "low" if answer == "l" else "normal" if answer == "n" else priority
    save(settings)
    apply_priority(settings["priority"])
    print(f"{GREEN}Searches will use up to {settings['workers']} worker process(es) at "
          f"{'below-normal' if settings['priority'] == 'low' else 'normal'} priority.{RESET}")
    return settings


def startup_prompt(interactive=True):
    """At launch: apply the saved priority and language. Then, interactively,
    on the first run (no saved compute setting) show the hardware and ask;
    later, show the saved setting in one line (Enter keeps it, C changes it)."""
    apply_priority()
    language = apply_language()
    if not interactive:
        return
    settings = load()
    saved = settings.get("language")
    if saved is not None and str(saved).strip().lower() != language:
        print(f"{YELLOW}The saved language {saved!r} is not available; using English "
              f"(menu key L changes it).{RESET}")
    if "workers" in settings:
        cpus = available_cpus()
        print(f"\n{CYAN}Compute:{RESET} up to {YELLOW}{workers()}{RESET} of {cpus} threads, "
              f"{'below-normal' if settings.get('priority', 'low') == 'low' else 'normal'} priority.")
        if input(f"{GREY}Enter = keep, C = change: {RESET}").strip().lower() != "c":
            return
        configure()
    else:
        banner("Compute settings", "How much of this computer the toolkit's searches may use")
        configure(first_time=True)


def run():
    banner("Compute Settings", "Worker processes and priority for the toolkit's searches")
    configure()


if __name__ == "__main__":
    run()
