import glob
import mmap
import os
import gzip
import re
import secrets
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


NGRAM_DIRECTORY = Path(__file__).resolve().parent.parent / "N-grams"
SPACES_DIRECTORY = NGRAM_DIRECTORY / "Spaces"
# Raw binary tables of the models (git-ignored), mapped by every process that
# scores with them, so they all use one copy in memory: see _shared_table().
CACHE_DIRECTORY = NGRAM_DIRECTORY / ".cache"
# A smaller .gz table (2- to 4-grams) unpacks in milliseconds and fits a core's
# own cache: each process keeps its own.
SHARED_TABLE_BYTES = 1 << 20
DEFAULT_NGRAM_SIZE = 5
_NGRAM_FILES = {
    2: "2-grams_english_jarlve_reddit_v1912.gz",
    3: "3-grams_english_jarlve_reddit_v1912.gz",
    4: "4-grams_english_jarlve_reddit_v1912.gz",
    5: "5-grams_english_practicalcryptography_wortschatz.txt",
    6: "6-grams_english_jarlve_reddit_v1912.gz",
}
DEFAULT_NGRAM_PATH = NGRAM_DIRECTORY / _NGRAM_FILES[DEFAULT_NGRAM_SIZE]
# English letter frequencies (%) in A-Z order: the one copy every tool uses.
ENGLISH_FREQUENCIES = (
    8.12, 1.49, 2.71, 4.32, 12.02, 2.30, 2.03, 5.92, 7.31, 0.10, 0.69, 3.98, 2.61,
    6.95, 7.68, 1.82, 0.11, 6.02, 6.28, 9.10, 2.88, 1.11, 2.09, 0.17, 2.11, 0.07,
)

# Byte-level tables: map ASCII 'A'-'Z' to codes 0-25 and drop every other byte.
_LETTER_CODES = bytes.maketrans(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", bytes(range(26)))
_NON_LETTERS = bytes(byte for byte in range(256) if not 65 <= byte <= 90)
_CODES_TO_LETTERS = bytes.maketrans(bytes(range(26)), b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def text_to_codes(text: str) -> bytes:
    """Return the A-Z letters of ``text`` (case-insensitive) as bytes of codes 0-25.

    Equivalent to keeping ``char for char in text.upper() if "A" <= char <= "Z"``
    but runs in C, which matters inside solver loops.
    """
    return text.upper().encode("ascii", "ignore").translate(_LETTER_CODES, _NON_LETTERS)


def codes_to_text(codes: bytes | bytearray) -> str:
    """Inverse of :func:`text_to_codes` for codes 0-25."""
    return bytes(codes).translate(_CODES_TO_LETTERS).decode("ascii")


def _native_ngram_total():
    """The C n-gram total, or None when the library is not built."""
    import os
    if os.environ.get("CCT_NATIVE", "1") == "0":
        return None
    try:
        import native
        from native import fast
        if not native.available():
            return None
        function, pointer = native.library().cct_ngram_total, fast._scores_pointer
    except Exception:
        return None

    def total(codes, scores, ngram_size):
        if not isinstance(codes, bytes):
            codes = bytes(codes)
        found = function(codes, len(codes), pointer(scores), ngram_size)
        if found < 0:
            raise ValueError("n-gram scoring takes letter codes 0-25 only")
        return found
    return total


_c_total = _native_ngram_total()


def ngram_total(codes: bytes | bytearray, scores: bytes | bytearray | memoryview, ngram_size: int) -> int:
    """Sum of the table scores of every overlapping n-gram of ``codes`` (0-25
    letter codes), computed in C. The hot loop of every solver. Raises
    native.NativeUnavailable (with build instructions) when the C library is
    not built; it is looked up again on each call until it is, so building it
    from menu 91 works without a restart."""
    global _c_total
    if _c_total is None:
        _c_total = _native_ngram_total()
        if _c_total is None:
            import native
            native.require()
            raise native.NativeUnavailable(native.MISSING_MESSAGE)
    return _c_total(codes, scores, ngram_size)


@dataclass(frozen=True)
class NgramModel:
    size: int
    path: Path

    @property
    def scores(self) -> bytes | bytearray | memoryview:
        """The table, one byte per n-gram: a read-only view of the copy all
        processes share, or bytes / a bytearray of this process alone."""
        return _load_model_data(str(self.path), self.size)


@dataclass(frozen=True)
class SpacingNgramModel:
    size: int
    alphabet: str
    path: Path

    @property
    def scores(self) -> bytes:
        return _load_spacing_model_data(str(self.path), self.size, self.alphabet)


def resolve_ngram_path(ngram_size: int = DEFAULT_NGRAM_SIZE) -> Path:
    try:
        filename = _NGRAM_FILES[ngram_size]
    except KeyError as exc:
        supported = ", ".join(map(str, sorted(_NGRAM_FILES)))
        raise ValueError(f"Unsupported n-gram size {ngram_size}; choose {supported}.") from exc
    return NGRAM_DIRECTORY / filename


LANGUAGE_DIRECTORY = NGRAM_DIRECTORY / "Languages"
CORPUS_DIRECTORY = NGRAM_DIRECTORY / "N-gram normalization"
# The session language (the language of the plaintext the tools score
# against). An environment variable, so worker processes inherit it.
LANGUAGE_ENV = "CCT_LANGUAGE"


@lru_cache(maxsize=1)
def available_language_models() -> dict[str, Path]:
    """{language: path} of the 5-gram models in N-grams/Languages whose .ini
    gives the 26-letter alphabet A-Z (the scoring tables are 26^5 bytes)."""
    models = {}
    for path in sorted(LANGUAGE_DIRECTORY.glob("5-grams_*.gz")):
        ini = path.with_suffix(".ini")
        try:
            alphabet = next((line.split("=", 1)[1].strip() for line in ini.read_text(encoding="latin-1").splitlines()
                             if line.startswith("Alphabet=")), "")
        except OSError:
            continue
        if alphabet == "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            models[path.name.split("_")[1]] = path
    return models


def languages() -> list[str]:
    """Every language the tools can score against: English, then the others
    that have a 5-gram model in N-grams/Languages."""
    return ["english"] + [name for name in available_language_models() if name not in ("english", "names")]


def current_language() -> str:
    """The session language: 'english' unless set (menu key L, or CCT_LANGUAGE)."""
    name = os.environ.get(LANGUAGE_ENV, "english").strip().lower()
    return name if name in languages() else "english"


def set_language(name: str) -> None:
    name = name.strip().lower()
    if name not in languages():
        raise ValueError(f"unknown language {name!r}; choose one of {', '.join(languages())}")
    os.environ[LANGUAGE_ENV] = name


def default_ngram_path(size: int = DEFAULT_NGRAM_SIZE) -> Path:
    """The model a tool uses when it does not ask: for English the toolkit's
    English model of that size (unchanged), for another language its 5-gram
    model (the only size there is)."""
    language = current_language()
    if language == "english":
        return resolve_ngram_path(size)
    return available_language_models()[language]


DICTIONARY_DIRECTORY = NGRAM_DIRECTORY.parent / "Dictionaries"
ENGLISH_WORDS = DICTIONARY_DIRECTORY / "english.txt"


def word_list_path(path=None, language: str | None = None) -> Path:
    """The word list a tool reads: ``path`` when one is given (a list of the
    user's or a test's own); otherwise Dictionaries/<language>.txt for the
    session language (or ``language``), English when that language has none."""
    if path is not None:
        return Path(path)
    candidate = DICTIONARY_DIRECTORY / f"{(language or current_language())}.txt"
    return candidate if candidate.is_file() else ENGLISH_WORDS


def language_corpus_path(language: str | None = None) -> Path | None:
    """Sample sentences of a language (upper case, from the AZdecrypt
    normalization files), used as same-length references; None if absent."""
    path = CORPUS_DIRECTORY / f"{(language or current_language()).capitalize()} normalization.txt"
    return path if path.is_file() else None


def ngram_model_choices() -> list[tuple[int, str, Path]]:
    """The n-gram models the tools offer, as (number, label, path): English
    sizes 2-6 numbered by their size, then every language's 5-gram model and
    the other English models in N-grams, numbered from 7."""
    choices = [(size, f"English {size}-grams", resolve_ngram_path(size)) for size in sorted(_NGRAM_FILES)]
    extra = [(path.name if language == "english" else f"{language.capitalize()} 5-grams", path)
             for language, path in available_language_models().items()]
    defaults = set(_NGRAM_FILES.values())
    extra += [(path.name, path) for path in sorted(NGRAM_DIRECTORY.glob("[2-6]-grams_*"))
              if path.name not in defaults and path.suffix in (".gz", ".txt")]
    return choices + [(7 + index, label, path) for index, (label, path) in enumerate(extra)]


def select_ngram_path(default_size: int = DEFAULT_NGRAM_SIZE) -> Path:
    """Ask for the n-gram model: an English size (2-6), another language or
    model by number, or a file path. Enter keeps the session language's model
    (English n-grams of ``default_size`` unless a language is set)."""
    from theme import GREY, YELLOW, RESET
    choices = ngram_model_choices()
    default_path = default_ngram_path(default_size)
    default_number = next((number for number, _, path in choices if path == default_path), default_size)
    print(f"\n{GREY}N-gram model (language of the plaintext):{RESET}")
    for number, label, _ in choices:
        print(f"  [{number}] {label}{' (default)' if number == default_number else ''}")
    answer = input(f"Number or file path (Enter = {YELLOW}{default_number}{RESET}): ").strip().strip('"\'')
    if not answer:
        return default_path
    if answer.isdigit():
        found = next((path for number, _, path in choices if number == int(answer)), None)
        if found is not None:
            return found
    for candidate in (Path(answer), NGRAM_DIRECTORY / answer):
        if candidate.is_file():
            return candidate
    print(f"{YELLOW}'{answer}' is not a listed model or a file; using {default_path.name}.{RESET}")
    return default_path


def select_spacing_model_path(ngram_path: Path) -> Path:
    """Ask for the word-spacing language; the default matches the language of
    ``ngram_path`` (English when no language name is in it)."""
    from theme import GREY, YELLOW, RESET
    models = available_spacing_models()
    if not models:
        raise FileNotFoundError(f"No spacing n-gram models found under {SPACES_DIRECTORY}")
    name = re.sub(r"[^a-z0-9]", "", Path(ngram_path).name.casefold())
    default_index = next((index for index, path in enumerate(models)
                          if re.sub(r"[^a-z0-9]", "", path.parent.name.casefold()) in name), 0)
    print(f"\n{GREY}Select spacing language:{RESET}")
    for index, path in enumerate(models):
        print(f"  [{index + 1}] {path.parent.name}{' (DEFAULT)' if index == default_index else ''}")
    while True:
        choice = input(f"Language number (default {default_index + 1}): ").strip()
        if not choice:
            return models[default_index]
        if choice.isdigit() and 1 <= int(choice) <= len(models):
            return models[int(choice) - 1]
        print(f"{YELLOW}Choose a number from 1 to {len(models)}.{RESET}")


def available_spacing_models() -> list[Path]:
    return sorted(
        (
            model_path.resolve()
            for model_path in SPACES_DIRECTORY.glob("*/*.gz")
            if model_path.with_suffix(".ini").is_file()
        ),
        key=lambda path: (path.parent.name.casefold(), path.name.casefold()),
    )


@lru_cache(maxsize=None)
def load_spacing_model(file_path: str | Path) -> SpacingNgramModel:
    path = Path(file_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Spacing n-gram data file not found: {path}")

    configuration_path = path.with_suffix(".ini")
    if not configuration_path.is_file():
        raise FileNotFoundError(f"Spacing n-gram configuration not found: {configuration_path}")

    configuration = {}
    with configuration_path.open("rt", encoding="ascii") as configuration_file:
        for line in configuration_file:
            key, separator, value = line.rstrip("\r\n").partition("=")
            if separator:
                configuration[key.strip()] = value

    try:
        ngram_size = int(configuration["N-gram size"].strip())
        alphabet = configuration["Alphabet"]
    except (KeyError, ValueError) as exc:
        raise ValueError(f"Invalid spacing n-gram configuration: {configuration_path}") from exc

    if ngram_size < 1 or not alphabet or len(set(alphabet)) != len(alphabet):
        raise ValueError(f"Invalid n-gram size or alphabet in {configuration_path}")
    if " " not in alphabet:
        raise ValueError(f"Spacing n-gram alphabet has no space symbol: {configuration_path}")

    return SpacingNgramModel(ngram_size, alphabet, path)


@lru_cache(maxsize=None)
def _load_spacing_model_data(file_path: str, ngram_size: int, alphabet: str) -> bytes:
    path = Path(file_path)
    with gzip.open(path, "rb") as ngram_file:
        scores = ngram_file.read()

    expected_size = len(alphabet) ** ngram_size
    if len(scores) != expected_size:
        raise ValueError(
            f"Expected {expected_size} binary scores for {ngram_size}-grams in {path}, "
            f"found {len(scores)}."
        )
    return scores


def add_spaces(text: str, model: SpacingNgramModel) -> str:
    """Insert word boundaries: the spacing with the highest mean score under the
    space-aware n-gram model, with a space before and after the text (in C,
    native/spacing.c). Only the characters of the model's alphabet are kept."""
    alphabet_indices = {char: index for index, char in enumerate(model.alphabet)}
    letters = "".join(
        char for char in text.upper()
        if char in alphabet_indices and char != " "
    )
    if not letters:
        return ""
    from native import spacing
    breaks = spacing.breaks([alphabet_indices[char] for char in letters], model.scores, model.size,
                            len(model.alphabet), alphabet_indices[" "])
    return "".join(" " + char if space else char for char, space in zip(letters, breaks))


@lru_cache(maxsize=None)
def load_ngram_scores(file_path: str | Path = DEFAULT_NGRAM_PATH) -> NgramModel:
    path = Path(file_path).resolve()
    size_match = re.match(r"(\d+)-grams_", path.name)
    if not size_match:
        raise ValueError(f"Cannot determine n-gram size from filename: {path.name}")
    ngram_size = int(size_match.group(1))
    if not path.is_file():
        raise FileNotFoundError(f"N-gram data file not found: {path}")
    return NgramModel(ngram_size, path)


def _map_table(cache_path: Path, expected_size: int) -> memoryview | None:
    """Read-only view of a cached table; None when there is none of that size."""
    try:
        with open(cache_path, "rb") as table_file:
            if os.fstat(table_file.fileno()).st_size == expected_size:
                return memoryview(mmap.mmap(table_file.fileno(), 0, access=mmap.ACCESS_READ))
    except (OSError, ValueError):
        pass
    return None


def _shared_table(path: Path, expected_size: int, parts) -> memoryview | None:
    """The table of the model file ``path``, mapped from N-grams/.cache.

    Every process that maps the file uses the same physical memory, so parallel
    workers share the processor's last-level cache instead of competing for it
    with private copies. Mapped read-only: on Windows a copy-on-write mapping
    would charge the whole table to each process. ``parts()`` gives the table
    in pieces when the cache does not hold it yet. Safe when several processes
    do this at once: each writes its own temporary file, and one that cannot
    move it into place (Windows: another process has the table mapped) uses the
    file that is there. None when the folder cannot be used (read-only install,
    full disk): the caller then keeps the table in its own memory."""
    stat = path.stat()
    cache_path = CACHE_DIRECTORY / f"{path.name}.{stat.st_size}.{stat.st_mtime_ns}.bin"
    table = _map_table(cache_path, expected_size)
    if table is not None:
        _remove_stale_tables(path.name, cache_path)
        return table
    temporary_path = CACHE_DIRECTORY / f"{cache_path.name}.{os.getpid()}-{secrets.token_hex(4)}.tmp"
    attempts = 1
    try:
        CACHE_DIRECTORY.mkdir(exist_ok=True)
        _remove_stale_tables(path.name, cache_path)
        with open(temporary_path, "xb") as table_file:
            for part in parts():
                table_file.write(part)
            table_file.flush()
            os.fsync(table_file.fileno())
        attempts = 10
        os.replace(temporary_path, cache_path)
    except OSError:
        pass
    finally:
        _remove_file(temporary_path)        # gone already when it was moved into place
    for attempt in range(attempts):         # Windows: locked for a moment while another process moves its own in
        if attempt:
            time.sleep(0.02)
        table = _map_table(cache_path, expected_size)
        if table is not None:
            return table
    return None


def _remove_stale_tables(model_name: str, keep: Path) -> None:
    """Delete tables made from an earlier version of a model file, and temporary
    files a stopped process left behind over an hour ago."""
    name = glob.escape(model_name)
    for stale in CACHE_DIRECTORY.glob(f"{name}.*.bin"):
        if stale != keep:
            _remove_file(stale)
    for left_over in CACHE_DIRECTORY.glob(f"{name}.*.tmp"):
        try:
            if time.time() - left_over.stat().st_mtime > 3600:
                _remove_file(left_over)
        except OSError:
            pass


def _remove_file(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass                                # in use by another process (Windows)


@lru_cache(maxsize=None)
def _load_model_data(file_path: str, ngram_size: int) -> bytes | bytearray | memoryview:
    path = Path(file_path)
    expected_size = 26 ** ngram_size
    if path.suffix == ".gz":
        def unpack(piece=1 << 20):
            found = 0
            with gzip.open(path, "rb") as ngram_file:
                while part := ngram_file.read(piece):
                    found += len(part)
                    yield part
            if found != expected_size:
                raise ValueError(
                    f"Expected {expected_size} binary scores for {ngram_size}-grams in {path}, "
                    f"found {found}."
                )

        if expected_size >= SHARED_TABLE_BYTES and path.is_relative_to(NGRAM_DIRECTORY):
            table = _shared_table(path, expected_size, unpack)
            if table is not None:
                return table
        return b"".join(unpack(-1))

    # Parsing the text format costs ~2 s for 5-grams; the raw table maps in ms.
    parsed = []

    def parse():
        parsed.append(_parse_text_model(path, ngram_size))
        return parsed

    table = _shared_table(path, expected_size, parse)
    if table is not None:
        return table
    return parsed[0] if parsed else _parse_text_model(path, ngram_size)


def _parse_text_model(path: Path, ngram_size: int) -> bytearray:
    with open(path, "rt", encoding="ascii") as ngram_file:
        contents = ngram_file.read()

    pattern = re.compile(rf"([A-Z]{{{ngram_size}}})\s*(\d{{1,3}})")
    scores = bytearray(26 ** ngram_size)
    entries_loaded = 0
    weights = [26 ** power for power in range(ngram_size - 1, -1, -1)]
    for ngram, score_text_value in pattern.findall(contents):
        score = int(score_text_value)
        if score > 255:
            raise ValueError(f"Invalid n-gram score {score} in {path}")
        ngram_index = 0
        for weight, code in zip(weights, ngram.encode("ascii")):
            ngram_index += weight * (code - 65)
        scores[ngram_index] = score
        entries_loaded += 1
    if not entries_loaded:
        raise ValueError(f"No {ngram_size}-gram scores found in {path}")
    return scores


def score_text(
    text: str,
    ngram_scores: NgramModel | dict[str, int],
    ngram_size: int | None = None,
) -> float:
    if not ngram_scores:
        raise ValueError("N-gram scores are required to score text.")
    if isinstance(ngram_scores, NgramModel):
        model = ngram_scores
        scores = model.scores
        ngram_size = model.size if ngram_size is None else ngram_size
    else:
        scores = ngram_scores
        ngram_size = len(next(iter(scores))) if ngram_size is None else ngram_size

    if isinstance(scores, (bytes, bytearray, memoryview)):
        codes = text_to_codes(text)
        if len(codes) < ngram_size:
            return float("inf")
        total_score = ngram_total(codes, scores, ngram_size)
        return 255 - total_score / (len(codes) - ngram_size + 1)

    letters = "".join(char for char in text.upper() if "A" <= char <= "Z")
    if len(letters) < ngram_size:
        return float("inf")
    total_score = sum(
        scores.get(letters[index:index + ngram_size], 0)
        for index in range(len(letters) - ngram_size + 1)
    )
    # The source files assign larger byte scores to more likely n-grams;
    # convert their mean to a cost so existing solvers can keep minimizing.
    return 255 - total_score / (len(letters) - ngram_size + 1)
