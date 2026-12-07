"""The session ciphertext: set once, offered to every tool.

Tools read their ciphertext with ``input()``. When a session ciphertext is
set, ``install_input_hook`` makes every prompt that asks for a ciphertext show
``[Enter = session ciphertext]``; pressing Enter returns the stored text, and
typing anything else uses what was typed. Prompts about files, keys or
plaintext are left alone.

``read_text`` reads a pasted ciphertext over several lines (a single
``input()`` takes only the first line of a paste, and the rest would spill
into the following prompts) or the contents of a text file
(``read_text_file``: UTF-8, UTF-16 with a byte-order mark, or Windows-1252).

``summary`` and ``length_label`` give the length of the session text: its
letters, or its cipher symbols (``symbols.tokenize``) when it also has digits
or signs. The count is made once, when the text is set.
"""
import builtins
import codecs
import os
import re

from theme import GREY, RESET, YELLOW, strip_ansi

_state = {"ciphertext": None, "size": ""}
_original_input = builtins.input
_ASKS_FOR_CIPHERTEXT = re.compile(
    r"cipher\s*-?\s*text|encrypted (text|message)|text to (decrypt|crack|analy[sz]e|solve|format)"
    r"|^\s*enter (the )?text\s*:", re.IGNORECASE)
_NOT_THE_TEXT = re.compile(r"\b(file|path|save|key|keyword|plaintext|crib|length|width|period|number|characters)\b"
                           r"|y/n|\[y\]", re.IGNORECASE)


def get_ciphertext():
    return _state["ciphertext"]


def set_ciphertext(text):
    text = " ".join(text.split()) if text else None
    if text != _state["ciphertext"]:
        _state["suggestions"] = []      # they described the previous text
        _state["size"] = _length(text) if text else ""
    _state["ciphertext"] = text or None


def set_suggestions(suggestions):
    """Tools the analyzer recommends for the current ciphertext, best first:
    a list of (module name or menu number, note). Shown in the main menu."""
    _state["suggestions"] = list(suggestions)


def get_suggestions():
    return list(_state.get("suggestions") or [])


def _length(text) -> str:
    """'N letters' (str.isalpha) for a text of letters; 'N symbols' as
    symbols.tokenize reads them (digits by its 'auto' rule) when the text also
    has digits or signs; 'N characters' (non-space) when it has more distinct
    symbols than tokenize supports."""
    import symbols
    letters = sum(ch.isalpha() for ch in text)
    try:
        count = len(symbols.tokenize(text))
    except ValueError:
        return f"{sum(not ch.isspace() for ch in text)} characters"
    # Every letter is one symbol, so the counts are equal only for a letter text.
    return f"{letters} letters" if count == letters else f"{count} symbols"


def length_label() -> str:
    """The session ciphertext's length as summaries show it: 'N letters',
    'N symbols', or 'N characters' past tokenize's 256-symbol limit; '' when
    no ciphertext is set."""
    text = _state["ciphertext"]
    return (_state.get("size") or _length(text)) if text else ""


def summary(limit=40) -> str:
    """The session ciphertext cut to ``limit`` characters, then its length in
    brackets (see length_label); '' when no ciphertext is set."""
    text = _state["ciphertext"]
    if not text:
        return ""
    preview = text if len(text) <= limit else text[:limit - 3] + "..."
    return f"{preview} ({length_label()})"


def asks_for_ciphertext(prompt) -> bool:
    plain = strip_ansi(prompt)
    return bool(_ASKS_FOR_CIPHERTEXT.search(plain)) and not _NOT_THE_TEXT.search(
        _ASKS_FOR_CIPHERTEXT.sub("", plain))


def _pending_input(wait=0.08) -> bool:
    """True when more typed or pasted input is already waiting on the console.
    Only meaningful for an interactive terminal."""
    import sys
    import time
    if not sys.stdin.isatty():
        return False
    if os.name == "nt":
        import msvcrt
        deadline = time.time() + wait
        while time.time() < deadline:
            if msvcrt.kbhit():
                return True
            time.sleep(0.01)
        return False
    import select
    return bool(select.select([sys.stdin], [], [], wait)[0])


def _read_paste(first_line: str) -> str:
    """A pasted ciphertext arrives as several lines at once: after the first
    line, keep reading while more pasted input is waiting, so the extra lines
    do not answer the tool's next prompts."""
    lines = [first_line]
    while _pending_input():
        try:
            lines.append(_original_input())
        except EOFError:
            break
    return " ".join(line.strip() for line in lines if line.strip())


def _input(prompt=""):
    if not asks_for_ciphertext(prompt):
        return _original_input(prompt)
    text = _state["ciphertext"]
    hint = f"{GREY}[Enter = session ciphertext]{RESET} " if text else ""
    answer = _read_paste(_original_input(f"{prompt}{hint}"))
    return answer if answer.strip() or not text else text


def install_input_hook():
    builtins.input = _input


def read_text_file(path) -> str:
    """The text of a file: UTF-16 when it starts with a UTF-16 byte-order mark,
    else UTF-8 (a UTF-8 byte-order mark is skipped), else Windows-1252, with a
    printed note. Undecodable bytes are never dropped: raises
    UnicodeDecodeError when the file is none of these, and OSError when it
    cannot be read."""
    with open(path, "rb") as handle:
        data = handle.read()
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252")
    print(f"{GREY}{os.path.basename(path)} is not UTF-8; read as Windows-1252.{RESET}")
    return text


def read_text(prompt="Paste the ciphertext (several lines are fine; finish with an empty line),\n"
                     "or enter the path of a .txt file:"):
    """Multi-line paste (ended by an empty line) or a file path. Returns '' if nothing.
    A file that cannot be read or decoded is reported, and reading continues."""
    print(f"{GREY}{prompt}{RESET}")
    lines = []
    while True:
        try:
            line = _original_input()
        except EOFError:
            break
        if not line.strip():
            if lines:
                break
            continue
        candidate = line.strip().strip('"\'')
        if not lines and os.path.isfile(candidate):
            try:
                return read_text_file(candidate)
            except UnicodeDecodeError:
                print(f"{YELLOW}{candidate} is not UTF-8, UTF-16 (with a byte-order mark) or Windows-1252 text. "
                      f"Save it as UTF-8, or paste the text:{RESET}")
            except OSError as error:
                print(f"{YELLOW}{candidate} could not be read ({error.strerror or error}). "
                      f"Enter another path, or paste the text:{RESET}")
            continue
        lines.append(line)
    return "\n".join(lines)
