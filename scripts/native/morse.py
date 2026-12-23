"""Python wrapper for the Morse cipher engine (morse.c): the exhaustive Morbit
and Pollux searches and the Fractionated Morse annealer. Raises
native.NativeUnavailable when the C library is not built (no Python fallback).

Each C call handles about WORK cipher symbols, well under 0.3 s, so progress
can be shown and Ctrl+C keeps the best result so far."""
import ctypes
import random

import native
from native.fast import _scores_pointer

MAXSYM = 26
WORK = 10_000_000
UNITS = {9: 2, 10: 1, 26: 3}               # cipher alphabet -> Morse symbols per cipher symbol
KEYS = {9: 362_880, 10: 59_049}            # 9! and 3^10

_i32, _i64, _f64, _u8 = ctypes.c_int32, ctypes.c_int64, ctypes.c_double, ctypes.c_uint8
_p, _v = ctypes.c_char_p, ctypes.c_void_p


class Cipher(ctypes.Structure):
    _fields_ = [("n", _i32), ("cipher", _p), ("nsym", _i32), ("unit", _i32), ("scores", _v), ("size", _i32),
                ("weight", _f64), ("penalty", _f64)]


class State(ctypes.Structure):
    _fields_ = [("key", _u8 * MAXSYM), ("best", _u8 * MAXSYM), ("current_score", _f64), ("best_score", _f64),
                ("temp", _f64), ("ratio", _f64), ("step", _i64), ("iterations", _i64),
                ("rng", ctypes.c_uint64 * 4), ("started", _i32)]


_C, _S = ctypes.POINTER(Cipher), ctypes.POINTER(State)


def make_cipher(codes, nsym, ngram_model, penalty, weight=0.5):
    """A Cipher struct plus the bytes it points to. ``codes``: 0..nsym-1;
    ``nsym``: 9 (Morbit), 10 (Pollux) or 26 (Fractionated Morse)."""
    codes = bytes(codes)
    if nsym not in UNITS:
        raise ValueError("the cipher alphabet must have 9, 10 or 26 symbols")
    if not codes or max(codes) >= nsym:
        raise ValueError("the text is empty or has a symbol outside the cipher alphabet")
    cipher = Cipher(len(codes), codes, nsym, UNITS[nsym], _scores_pointer(ngram_model.scores), ngram_model.size,
                    weight, penalty)
    cipher._keep = codes
    return cipher


def score(cipher, key):
    """(fitness, letter codes) of one key: the unit number of every cipher symbol."""
    function = native.function("cct_morse_score", _f64, [_C, _p, _p, ctypes.POINTER(_i32)])
    if len(key) != cipher.nsym:
        raise ValueError(f"the key needs {cipher.nsym} entries")
    out, count = ctypes.create_string_buffer(2 * cipher.n + 8), _i32()
    fitness = function(ctypes.byref(cipher), bytes(key), out, ctypes.byref(count))
    return fitness, out.raw[:count.value]


def search(cipher, max_bad, keep=5, report=None):
    """Try every key. Returns ([(fitness, key)] best first, keys within
    ``max_bad`` bad groups, keys tried). ``report(tried, best fitness)`` is
    called between C calls."""
    function = native.function("cct_morse_search", _i64, [_C, _i64, _i64, _i32, _i32, ctypes.POINTER(_f64), _p,
                                                          ctypes.POINTER(_i32)])
    fits, keys, kept = (_f64 * keep)(), ctypes.create_string_buffer(keep * cipher.nsym), _i32()
    total, chunk = KEYS[cipher.nsym], max(1, min(20_000, WORK // cipher.n))
    first = valid = 0
    try:
        while first < total:
            found = function(ctypes.byref(cipher), first, chunk, max_bad, keep, fits, keys, ctypes.byref(kept))
            if found < 0:
                raise MemoryError("the C engine could not allocate its buffers")
            valid += found
            first = min(total, first + chunk)
            if report is not None:
                report(first, fits[0] if kept.value else 0.0)
    except KeyboardInterrupt:
        print("\nSearch interrupted; keeping the best result so far.")
    width = cipher.nsym
    return [(fits[k], keys.raw[k * width:(k + 1) * width]) for k in range(kept.value)], valid, first


def anneal(cipher, start_key, iterations, t_start, t_end=0.1, seed=None, polish_rounds=20, report=None):
    """One annealing run over the 26 triples, then the swap polish. Returns
    (fitness, key). ``report(step, best fitness)`` is called between C calls."""
    init = native.function("cct_morse_init", None, [_S, ctypes.c_uint64, _i64, _f64, _f64])
    step = native.function("cct_morse_anneal", _i64, [_C, _i64, _S])
    polish = native.function("cct_morse_polish", _f64, [_C, _i32, _S])
    if len(start_key) != cipher.nsym:
        raise ValueError(f"the starting key needs {cipher.nsym} entries")
    state = State()
    init(ctypes.byref(state), random.getrandbits(64) if seed is None else seed, max(1, int(iterations)),
         t_start, t_end)
    state.key[:len(start_key)] = state.best[:len(start_key)] = list(start_key)
    chunk = max(1, min(100_000, WORK // cipher.n))
    try:
        while True:
            done = step(ctypes.byref(cipher), chunk, ctypes.byref(state))
            if done < 0:
                raise ValueError("the C engine refused the input or ran out of memory")
            if report is not None and done:
                report(state.step, state.best_score)
            if done < chunk:
                break
    except KeyboardInterrupt:
        print("\nRun interrupted; keeping the best result so far.")
    fitness = polish(ctypes.byref(cipher), polish_rounds, ctypes.byref(state))
    return fitness, bytes(state.best[:cipher.nsym])
