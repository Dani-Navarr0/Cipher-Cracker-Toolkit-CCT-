"""Python wrapper for the symbol substitution engine (substitution.c): simple
(one-to-one) and homophonic substitution on any cipher alphabet of up to 256
symbols, with several ciphertexts sharing one key. Raises
native.NativeUnavailable when the C library is not built (no Python fallback).

Annealing runs in chunks of CHUNK moves so that progress can be shown and
Ctrl+C stops the run (keeping the best key so far) between chunks."""
import ctypes
import random

import native
from native.fast import _scores_pointer

MAXSYM = 256
CHUNK = 100_000

_i32, _i64, _f64, _u8 = ctypes.c_int32, ctypes.c_int64, ctypes.c_double, ctypes.c_uint8
_p, _v = ctypes.c_char_p, ctypes.c_void_p


class Cipher(ctypes.Structure):
    _fields_ = [("n", _i32), ("cipher", _p), ("nsym", _i32), ("nseg", _i32), ("seg_end", ctypes.POINTER(_i32)),
                ("scores", _v), ("size", _i32), ("weight", _f64), ("homophonic", _i32)]


class State(ctypes.Structure):
    _fields_ = [("key", _u8 * MAXSYM), ("best", _u8 * MAXSYM), ("current_score", _f64), ("best_score", _f64),
                ("temp", _f64), ("ratio", _f64), ("step", _i64), ("iterations", _i64),
                ("rng", ctypes.c_uint64 * 4), ("started", _i32)]


def make_cipher(codes, nsym, segment_ends, ngram_model, weight=0.5, homophonic=False):
    """A Cipher struct plus the objects it points to (kept alive with it).
    ``codes``: symbol codes 0..nsym-1 of all ciphertexts in a row;
    ``segment_ends``: the end (exclusive) of each ciphertext, the last = len(codes)."""
    codes = bytes(codes)
    ends = list(segment_ends) or [len(codes)]
    if not 1 <= nsym <= MAXSYM:
        raise ValueError(f"the cipher alphabet must have 1-{MAXSYM} symbols")
    if not homophonic and nsym > 26:
        raise ValueError("a simple substitution has at most 26 symbols; use homophonic mode")
    if codes and max(codes) >= nsym:
        raise ValueError("symbol codes must be below the alphabet size")
    if ends[-1] != len(codes) or any(b < a for a, b in zip([0] + ends, ends)):
        raise ValueError("segment ends must increase and end at the text length")
    seg = (_i32 * len(ends))(*ends)
    cipher = Cipher(len(codes), codes, nsym, len(ends), seg, _scores_pointer(ngram_model.scores),
                    ngram_model.size, weight, 1 if homophonic else 0)
    cipher._keep = (codes, seg)
    return cipher


def _fn(name, restype, argtypes):
    return native.function(name, restype, argtypes)


def anneal(cipher, start_key, iterations, t_start=20.0, t_end=0.1, seed=None, polish_rounds=20, report=None,
           chunk=CHUNK):
    """One annealing run in C, then the hill-climb polish.
    ``start_key``: plaintext letter (0-25) of every symbol; for a one-to-one key
    a permutation of 0..25 (slots past the alphabet hold the unused letters).
    ``report(step, temperature, best_score, best_key)`` is called after every chunk.
    Returns (final fitness, best key as a list)."""
    native.require()
    init = _fn("cct_sub_init", None, [ctypes.POINTER(State), ctypes.c_uint64, _i64, _f64, _f64])
    step = _fn("cct_sub_anneal", _i64, [ctypes.POINTER(Cipher), _i64, ctypes.POINTER(State)])
    polish = _fn("cct_sub_polish", _f64, [ctypes.POINTER(Cipher), _i32, ctypes.POINTER(State)])
    width = 26 if not cipher.homophonic else cipher.nsym
    if len(start_key) < width:
        raise ValueError(f"the starting key needs {width} entries")
    state = State()
    init(ctypes.byref(state), random.getrandbits(64) if seed is None else seed, max(1, int(iterations)),
         t_start, t_end)
    for slot, letter in enumerate(start_key[:width]):
        state.key[slot] = letter

    def best_key():
        return list(state.best[:width])
    try:
        while True:
            done = step(ctypes.byref(cipher), chunk, ctypes.byref(state))
            if done < 0:
                raise ValueError("the C engine refused the input (invalid symbols or segments) or ran out of memory")
            if report is not None and done:
                report(state.step, state.temp, state.best_score, best_key())
            if done < chunk:
                break
    except KeyboardInterrupt:
        print("\nPass interrupted; keeping the best result so far.")
        if not state.started:
            state.best[:] = state.key[:]
    final = polish(ctypes.byref(cipher), polish_rounds, ctypes.byref(state))
    return final, best_key()


def score(cipher, key):
    """(fitness, plaintext letter codes) of one key (one-shot, C)."""
    native.require()
    fn = _fn("cct_sub_score", _f64, [ctypes.POINTER(Cipher), _p, _p])
    width = 26 if not cipher.homophonic else cipher.nsym
    out = ctypes.create_string_buffer(max(1, cipher.n))
    value = fn(ctypes.byref(cipher), bytes(list(key[:width]) + [0] * (MAXSYM - width)), out)
    return value, out.raw[:cipher.n]
