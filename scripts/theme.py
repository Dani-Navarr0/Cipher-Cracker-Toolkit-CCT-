"""Single colour palette and layout helpers for the whole TUI.

Every module imports its colours from here, so the toolkit looks the same
everywhere and the palette can be changed in one place. The look is a calm
dashboard on a charcoal screen (bluloco-dark style): soft grey text, blue for
labels and numbers, a muted rose and amber for titles, thin grey lines instead
of filled bars, a faint highlight for the selected row and quiet "key label"
hints at the bottom.

Colours are 24-bit (true colour). RESET goes back to the toolkit's base style
(soft text on charcoal), not to the terminal's own colours, so the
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


# Low-contrast dark palette (bluloco-dark style).
NAVY_RGB = (30, 33, 40)        # screen background (charcoal; name kept for compatibility)
TEXT_RGB = (182, 188, 200)     # ordinary text
BLACK_RGB = (0, 0, 0)
WHITE_RGB = (220, 224, 232)    # brightest text, used sparingly
BAR_RGB = (42, 48, 62)         # faint highlight behind the selected row
CYAN_RGB = (112, 170, 230)     # soft sky blue: numbers, secondary information
BLUE_RGB = (66, 140, 236)      # labels, highlighted headings
PINK_RGB = (228, 96, 124)      # rose: titles, accents
PURPLE_RGB = (150, 132, 214)
HIGHLIGHT_RGB = BAR_RGB
YELLOW_RGB = (228, 188, 96)    # amber: values, keys, section titles
ORANGE_RGB = (218, 142, 88)
RED_RGB = (222, 92, 108)
GREEN_RGB = (122, 194, 124)
GREY_RGB = (112, 118, 134)     # hints, prompts, quiet labels
LINE_RGB = (58, 63, 76)        # separator lines

# The base style every RESET returns to: soft text on charcoal.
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
ACCENT = PINK                # titles

# Headings are plain coloured text (no filled bars); only the selected row
# gets a faint background.
HEADER = GREY                             # column headings
HEADER_HI = BLUE                          # the heading of the selected column
SELECTED = _on(WHITE_RGB, BAR_RGB) if _BACKGROUND else REVERSE  # selected row
KEY = BLUE                                # key name in the key hints ("Q")
KEY_LABEL = GREY                          # what the key does ("quit")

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
    """``steps`` colour codes running from light to deep blue (for the logo)."""
    stops = ((150, 196, 246), BLUE_RGB, (46, 98, 186))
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
    """A heading line: ``─ text ────── note ─`` with the title in bold rose,
    the note in grey at the right and thin grey lines, ``size`` columns wide
    (default: the usable width)."""
    size = size or width()
    head = f" {text} "[:max(0, size - 2)]
    tail = f" {note} "[:max(0, size - 2 - len(head) - 2)] if note else ""
    fill = max(0, size - 1 - len(head) - len(tail) - (1 if tail else 0))
    out = f"{LINE}─{RESET}{ACCENT}{BOLD}{head}{RESET}{LINE}{'─' * fill}{RESET}"
    if tail:
        out += f"{GREY}{tail}{RESET}{LINE}─{RESET}"
    return out


def keybar(parts) -> str:
    """Quiet key hints: "key label" parts as a blue key name and a grey label,
    separated by dots ("Q quit" -> Q quit · ...)."""
    out = []
    for part in parts:
        key, _, label = part.partition(" ")
        if key.islower():          # no key name, only a label ("type a number")
            key, label = "", part
        if not key:
            out.append(f"{KEY_LABEL}{label}{RESET}")
        else:
            out.append(f"{KEY}{key}{RESET}" + (f" {KEY_LABEL}{label}{RESET}" if label else ""))
    return " " + f" {LINE}·{RESET} ".join(out)


def banner(title: str, subtitle: str = "") -> None:
    """Standard module title block: one heading line, with the subtitle in
    the bar when it fits and on the line below when it does not."""
    fits = len(title) + len(subtitle) + 3 <= width()
    print(bar(title, subtitle if fits else ""))
    if subtitle and not fits:
        print(f" {GREY}{subtitle}{RESET}")


def section(title: str, note: str = "") -> None:
    """Heading for a part of a module's output, with an optional grey note."""
    extra = f" {GREY}{note}{RESET}" if note else ""
    print(f"\n{YELLOW}{BOLD}{title}{RESET}{extra}")
    rule()


def option(key, label: str, note: str = "") -> None:
    """One line of a numbered choice list."""
    extra = f" {GREY}{note}{RESET}" if note else ""
    print(f"  {YELLOW}[{key}]{RESET} {label}{extra}")
