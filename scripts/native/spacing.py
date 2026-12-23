"""Python wrapper of the word-spacing engine (spacing.c), which
ngram_scoring.add_spaces calls. Raises native.NativeUnavailable when the C
library is not built or lacks the engine (there is no Python fallback)."""
import ctypes

import native
from native.fast import _scores_pointer

_i32 = ctypes.c_int32
MAX_SIZE = 31


def breaks(codes, scores, size, alphabet_size, space):
    """Where the best spacing puts a space: a list of bools, True when one goes
    before that letter. ``codes``: the letters as positions in the alphabet;
    ``scores``: the table of alphabet_size ** size bytes; ``space``: the
    position of the space in the alphabet."""
    if not 1 <= size <= MAX_SIZE:
        raise ValueError(f"n-gram size {size} is outside 1-{MAX_SIZE}")
    if len(scores) != alphabet_size ** size:
        raise ValueError(f"expected {alphabet_size ** size} scores for {size}-grams over {alphabet_size} symbols, "
                         f"found {len(scores)}")
    search = native.function("cct_add_spaces", _i32, [ctypes.POINTER(_i32), _i32, ctypes.c_void_p, _i32, _i32, _i32,
                                                      ctypes.c_char_p])
    count = len(codes)
    before = ctypes.create_string_buffer(max(1, count))
    if search(native.i32(codes), count, _scores_pointer(scores), size, alphabet_size, space, before) < 0:
        raise MemoryError(f"not enough memory to space {count:,} letters")
    return [flag != 0 for flag in before.raw[:count]]
