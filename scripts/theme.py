"""Single colour palette and layout helpers for the whole TUI.

Every module imports its colours from here, so the toolkit looks the same
everywhere and the palette can be changed in one place. The look follows htop
on a dark navy screen: mostly blue, cyan and pink/purple text, yellow and
orange accents, a grey heading bar with black text (its sorted column in cyan),
a pink bar for the selected row and white keys on pink labels at the bottom.

Colours are 24-bit (true colour). RESET goes back to the toolkit's base style
(light text on navy), not to the terminal's own colours, so the navy
background survives every colour change; restore_terminal() hands the
terminal back at exit. Set NO_COLOR to turn colour off entirely
(https://no-color.org), or CCT_NO_BACKGROUND to keep the terminal's own
background and text colour.
"""
import atexit
import os
import re
import shutil
import sys

# The headings and bars use box-drawing characters: print UTF-8 even where the
# console or a pipe defaults to a legacy code page (cp1252 on Windows).
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass

def _enable_windows_escapes() -> bool:
    """Make a classic Windows console (cmd, PowerShell 5) read escape codes.

    Windows Terminal and the VS Code terminal always do; the classic console
    shows them as text unless ENABLE_VIRTUAL_TERMINAL_PROCESSING is set on its
    output handle. False only for a console that refuses it (before Windows 10),
    where colour is then turned off. Pipes and files are left alone.
    """
    if os.name != "nt":
        return True
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetStdHandle.restype = wintypes.HANDLE
        kernel32.GetStdHandle.argtypes = (wintypes.DWORD,)
        kernel32.GetConsoleMode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        kernel32.SetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        ok = True
        for which in (wintypes.DWORD(-11 & 0xFFFFFFFF), wintypes.DWORD(-12 & 0xFFFFFFFF)):  # stdout, stderr
            handle = kernel32.GetStdHandle(which)
            mode = wintypes.DWORD()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                continue                       # not a console: a pipe or a file
            if not kernel32.SetConsoleMode(handle, mode.value | 0x0004):   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
                ok = False
        return ok
    except (OSError, AttributeError, ValueError):
        return True


_ENABLED = "NO_COLOR" not in os.environ and _enable_windows_escapes()
_BACKGROUND = _ENABLED and "CCT_NO_BACKGROUND" not in os.environ
# Terminal escape sequences (colours and cursor codes): ESC [ parameters letter.
_ANSI = re.compile(r"\033\[[0-9;?]*[A-Za-z]")


def _code(sequence: str) -> str:
    return f"\033[{sequence}m" if _ENABLED else ""


def _fg(r: int, g: int, b: int) -> str:
    return _code(f"38;2;{r};{g};{b}")


def _on(fg: tuple, bg: tuple) -> str:
    """Text colour ``fg`` on background ``bg`` (for bars)."""
    return _code(f"38;2;{fg[0]};{fg[1]};{fg[2]};48;2;{bg[0]};{bg[1]};{bg[2]}")


# Colours sampled from the htop screenshot the theme copies.
NAVY_RGB = (12, 12, 40)        # screen background
TEXT_RGB = (214, 219, 240)     # ordinary text
BLACK_RGB = (0, 0, 0)
WHITE_RGB = (255, 255, 255)
BAR_RGB = (190, 192, 206)      # grey column-header bar
CYAN_RGB = (64, 208, 230)      # "CPU", "Mem", PIDs
BLUE_RGB = (78, 160, 255)      # command names
PINK_RGB = (222, 112, 222)     # "root", "Tasks:"
PURPLE_RGB = (166, 128, 255)
HIGHLIGHT_RGB = (232, 136, 240)  # selected row, key labels
YELLOW_RGB = (255, 214, 92)    # values ("26", "4 days")
ORANGE_RGB = (255, 158, 72)
RED_RGB = (255, 92, 130)       # negative nice value
GREEN_RGB = (110, 228, 170)    # memory meter (mint, to sit with the blues)
GREY_RGB = (140, 148, 196)     # blue-grey for hints
LINE_RGB = (58, 66, 128)       # dim blue for separator lines

# The base style every RESET returns to: light text on navy.
BASE = _on(TEXT_RGB, NAVY_RGB) if _BACKGROUND else ""
RESET = _code("0") + BASE
BOLD = _code("1")
REVERSE = _code("7")

# Semantic palette (names kept compatible with the modules' existing usage).
RED = _fg(*RED_RGB)          # errors, highlighted matches
GREEN = _fg(*GREEN_RGB)      # success, results
YELLOW = _fg(*YELLOW_RGB)    # values, keys, options
ORANGE = _fg(*ORANGE_RGB)    # warnings, notes that need attention
BLUE = _fg(*BLUE_RGB)        # labels, secondary headings
CYAN = _fg(*CYAN_RGB)        # section headings, secondary information
PINK = _fg(*PINK_RGB)        # titles, family names
PURPLE = _fg(*PURPLE_RGB)    # breadcrumbs, quiet emphasis
WHITE = _fg(*WHITE_RGB)
GREY = _fg(*GREY_RGB)        # hints, prompts
LINE = _fg(*LINE_RGB)        # separator lines
ACCENT = PINK                # titles and the logo

# Bars, as in htop: black text on a coloured background.
HEADER = _on(BLACK_RGB, BAR_RGB)          # grey heading bar (htop's column header)
HEADER_HI = _on(BLACK_RGB, CYAN_RGB)      # its highlighted part (htop's sorted "CPU%")
SELECTED = _on(BLACK_RGB, HIGHLIGHT_RGB)  # selected row (htop's highlighted process)
KEY = BOLD + _on(WHITE_RGB, BLACK_RGB)    # key name in the key bar (htop's "F1")
KEY_LABEL = _on(BLACK_RGB, HIGHLIGHT_RGB)  # what the key does (htop's "Help")

MAX_WIDTH = 78


def strip_ansi(text) -> str:
    """``text`` (any object, as str) without its terminal escape sequences
    (colour codes), for files and for measuring printed width."""
    return _ANSI.sub("", str(text))


def clip(text: str, size: int) -> str:
    """``text`` cut to ``size`` visible characters without splitting a colour
    code; ends with RESET when the cut drops the code that closed a colour."""
    out, shown, cut = [], 0, False
    for match in re.finditer(r"\033\[[0-9;?]*[A-Za-z]|.", str(text), re.S):
        piece = match.group()
        if len(piece) > 1:
            out.append(piece)
        elif shown < size:
            out.append(piece)
            shown += 1
        else:
            cut = True
    return "".join(out) + (RESET if cut and _ENABLED else "")


def gradient(steps: int) -> list:
    """``steps`` colour codes running cyan -> blue -> purple -> pink (for the logo)."""
    stops = (CYAN_RGB, BLUE_RGB, PURPLE_RGB, PINK_RGB)
    out = []
    for i in range(steps):
        t = i / max(1, steps - 1) * (len(stops) - 1)
        k = min(int(t), len(stops) - 2)
        a, b, f = stops[k], stops[k + 1], t - k
        out.append(_fg(*(round(x + (y - x) * f) for x, y in zip(a, b))))
    return out


def clear_screen() -> None:
    """Clear the screen (and scrollback) to the toolkit's background."""
    if _ENABLED:
        sys.stdout.write(f"{RESET}\033[2J\033[3J\033[H")
        sys.stdout.flush()
    else:
        os.system("cls" if os.name == "nt" else "clear")


def restore_terminal() -> None:
    """Give the terminal its own colours back (registered for exit)."""
    if _BACKGROUND:
        try:
            sys.stdout.write("\033[0m")
            sys.stdout.flush()
        except (ValueError, OSError):   # stdout already closed
            pass


atexit.register(restore_terminal)


def width() -> int:
    """Usable line width: the terminal width capped for readability."""
    return max(40, min(shutil.get_terminal_size((80, 24)).columns - 1, MAX_WIDTH))


def rule(char: str = "─", color: str = LINE) -> None:
    print(f"{color}{char * width()}{RESET}")


def bar(text: str, note: str = "", size: int = 0) -> str:
    """htop's column-header bar: ``text`` in black on cyan, then ``note`` in
    black on grey, filling ``size`` columns (default: the usable width)."""
    size = size or width()
    head = f" {text} "[:size]
    rest = f" {note}"[:size - len(head)] if note else ""
    return f"{HEADER_HI}{BOLD}{head}{RESET}{HEADER}{rest}{' ' * (size - len(head) - len(rest))}{RESET}"


def keybar(parts) -> str:
    """htop-style key bar: each "key label" part as a white key name followed
    by its label on a pink background ("Q quit" -> Q|quit)."""
    out = []
    for part in parts:
        key, _, label = part.partition(" ")
        if key.islower():          # no key name, only a label ("type a number")
            key, label = "", part
        out.append(f"{KEY} {key} {RESET}{KEY_LABEL}{label} {RESET}" if key else f"{KEY_LABEL} {label} {RESET}")
    return "".join(out)


def banner(title: str, subtitle: str = "") -> None:
    """Standard module title block: one htop header bar, with the subtitle in
    the bar when it fits and on the line below when it does not."""
    fits = len(title) + len(subtitle) + 3 <= width()
    print(bar(title.upper(), subtitle if fits else ""))
    if subtitle and not fits:
        print(f" {GREY}{subtitle}{RESET}")


def section(title: str, note: str = "") -> None:
    """Heading for a part of a module's output, with an optional grey note."""
    extra = f" {GREY}{note}{RESET}" if note else ""
    print(f"\n{CYAN}{BOLD}{title}{RESET}{extra}")
    rule()


def option(key, label: str, note: str = "") -> None:
    """One line of a numbered choice list."""
    extra = f" {GREY}{note}{RESET}" if note else ""
    print(f"  {YELLOW}[{key}]{RESET} {label}{extra}")
