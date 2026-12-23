/* Morse cipher attacks for tool 57: Morbit, Pollux and Fractionated Morse.
 *
 * The plaintext is written in Morse with x after each letter and xx after
 * each word, and the stream of . - x is cut into units: pairs (Morbit, 9
 * cipher digits), single symbols (Pollux, 10 digits, several per symbol) or
 * triples (Fractionated Morse, 26 letters; xxx never occurs). The key gives
 * each cipher symbol its unit, numbered in base 3 with . - x = 0 1 2 (the
 * first symbol is the highest digit).
 *
 * Decoding walks the Morse code tree. The state is the current group of dots
 * and dashes, so one table look-up per cipher symbol gives the letters it
 * completes and the next state. A group that is not one of the 26 letters, or
 * an x after a word break, is bad: it adds no letter and lowers the fitness,
 *   fitness = cct_fitness(letters) * (letters / (letters + bad))^penalty,
 * so a digit in the plaintext or a copying error does not hide the key.
 *
 * Morbit (9! keys) and Pollux (3^10 keys) are searched exhaustively in
 * ranges; Fractionated Morse (26! keys) is annealed in chunks (MorseState), so
 * Python can show progress and stop on Ctrl+C between calls. */
#include "cct_common.h"

#define MORSE_MAXSYM 26
#define MORSE_BAD 0                        /* states: a group that is no letter, until the next x; */
#define MORSE_START 1                      /* after the x that ends a letter; 2-31: a group of 1-4 symbols */
#define MORSE_WORD 32                      /* (1, then one bit per symbol, dash = 1); after xx or at the start */
#define MORSE_STATES 33

/* The cipher being attacked (mirrored by native/morse.py). */
typedef struct {
    int32_t n;               /* cipher symbols */
    const uint8_t *cipher;   /* codes 0..nsym-1 */
    int32_t nsym;            /* 9 Morbit, 10 Pollux, 26 Fractionated Morse */
    int32_t unit;            /* Morse symbols per cipher symbol: 2, 1 or 3 */
    const uint8_t *scores;   /* n-gram table (26^size) */
    int32_t size;            /* n-gram length */
    double weight;           /* entropy weight */
    double penalty;          /* exponent of the share of good groups */
} MorseCipher;

/* Resumable annealing state. key[s] = unit of cipher symbol s. */
typedef struct {
    uint8_t key[MORSE_MAXSYM], best[MORSE_MAXSYM];
    double current_score, best_score, temp, ratio;
    int64_t step, iterations;
    uint64_t rng[4];
    int32_t started;
} MorseState;

typedef struct { uint8_t letter[4]; uint8_t count, bad, next, unused; } MorseStep;

typedef struct {
    const MorseCipher *c;
    MorseStep step[MORSE_STATES][27];
    MorseStep end[MORSE_STATES];          /* the text ends in this state */
    uint8_t *letters;
    uint8_t is_present[MORSE_MAXSYM];
    int32_t present[MORSE_MAXSYM], npresent;
} MorseWork;

static const char *const MORSE_CODE[26] = {
    ".-", "-...", "-.-.", "-..", ".", "..-.", "--.", "....", "..", ".---", "-.-", ".-..", "--",
    "-.", "---", ".--.", "--.-", ".-.", "...", "-", "..-", "...-", ".--", "-..-", "-.--", "--.."};

static void morse_group(MorseStep *step, int state, const int8_t *letter_of) {
    if (state != MORSE_BAD && letter_of[state] >= 0) step->letter[step->count++] = (uint8_t)letter_of[state];
    else step->bad++;
}

/* Returns 0 when out of memory or the input is invalid. */
static int morse_init(MorseWork *w, const MorseCipher *c) {
    memset(w, 0, sizeof *w);
    w->c = c;
    if (c->n < 1 || c->nsym < 1 || c->nsym > MORSE_MAXSYM || c->unit < 1 || c->unit > 3 || c->size < 1) return 0;
    for (int32_t i = 0; i < c->n; i++) {
        if (c->cipher[i] >= c->nsym) return 0;
        w->is_present[c->cipher[i]] = 1;
    }
    for (int s = 0; s < c->nsym; s++) if (w->is_present[s]) w->present[w->npresent++] = s;
    int8_t letter_of[MORSE_WORD];
    memset(letter_of, -1, sizeof letter_of);
    for (int k = 0; k < 26; k++) {
        int node = 1;
        for (const char *p = MORSE_CODE[k]; *p; p++) node = 2 * node + (*p == '-');
        letter_of[node] = (int8_t)k;
    }
    int units = c->unit == 1 ? 3 : c->unit == 2 ? 9 : 27;
    for (int from = 0; from < MORSE_STATES; from++) {
        for (int unit = 0; unit < units; unit++) {
            MorseStep *step = &w->step[from][unit];
            int state = from;
            for (int place = units / 3; place; place /= 3) {
                int symbol = unit / place % 3;
                if (symbol < 2) {
                    if (state == MORSE_WORD) state = MORSE_START;
                    if (state != MORSE_BAD) state = state < 16 ? 2 * state + symbol : MORSE_BAD;
                } else if (state == MORSE_WORD) step->bad++;
                else if (state == MORSE_START) state = MORSE_WORD;
                else { morse_group(step, state, letter_of); state = MORSE_START; }
            }
            step->next = (uint8_t)state;
        }
        if (from != MORSE_START && from != MORSE_WORD) morse_group(&w->end[from], from, letter_of);
    }
    /* a unit completes at most two letters; every step writes four bytes */
    w->letters = (uint8_t *)malloc(2 * (size_t)c->n + 8);
    return w->letters != NULL;
}

/* Decode into w->letters; returns the number of letters, or -1 as soon as more
 * than max_bad groups are bad. */
static inline int32_t morse_decode(const MorseWork *w, const uint8_t *key, int32_t max_bad, int32_t *bad_out) {
    const MorseCipher *c = w->c;
    int32_t count = 0, bad = 0;
    int state = MORSE_WORD;
    for (int32_t i = 0; i < c->n; i++) {
        const MorseStep *step = &w->step[state][key[c->cipher[i]]];
        memcpy(w->letters + count, step->letter, 4);
        count += step->count;
        bad += step->bad;
        if (bad > max_bad) return -1;
        state = step->next;
    }
    const MorseStep *last = &w->end[state];
    memcpy(w->letters + count, last->letter, 4);
    *bad_out = bad + last->bad;
    return count + last->count;
}

static inline double morse_fitness(const MorseWork *w, const uint8_t *key, int32_t max_bad) {
    const MorseCipher *c = w->c;
    int32_t bad = 0, count = morse_decode(w, key, max_bad, &bad);
    if (count < c->size) return -9999.0;
    double fitness = cct_fitness(w->letters, count, c->scores, c->size, c->weight, -1.0);
    return bad ? fitness * pow((double)count / (count + bad), c->penalty) : fitness;
}

/* Fitness of one key; its letters go to `out` (room for 2n + 8) and their number
 * to *count. Returns -9999 for a text without n-grams or an invalid input. */
EXPORT double cct_morse_score(const MorseCipher *c, const uint8_t *key, uint8_t *out, int32_t *count) {
    MorseWork w;
    double fitness = -9999.0;
    *count = 0;
    int valid = morse_init(&w, c);
    for (int s = 0; valid && s < c->nsym; s++) valid = key[s] < 27;
    if (valid) {
        int32_t bad;
        fitness = morse_fitness(&w, key, INT32_MAX);
        *count = morse_decode(&w, key, INT32_MAX, &bad);
        memcpy(out, w.letters, (size_t)*count);
    }
    free(w.letters);
    return fitness;
}

/* ---- exhaustive search (Morbit, Pollux) */

static int morse_next_permutation(uint8_t *key, int n) {
    int i = n - 2, j = n - 1;
    while (i >= 0 && key[i] > key[i + 1]) i--;
    if (i < 0) return 0;
    while (key[j] < key[i]) j--;
    uint8_t t = key[i]; key[i] = key[j]; key[j] = t;
    for (i++, j = n - 1; i < j; i++, j--) { t = key[i]; key[i] = key[j]; key[j] = t; }
    return 1;
}

/* Keys number first .. first + count - 1: permutations of the 9 pairs in
 * lexicographic order (Morbit) or base-3 numbers (Pollux). Keys that differ
 * only on digits the text does not use decrypt alike: one of them is tried. A
 * key with more than max_bad bad groups is skipped. The best `keep` keys,
 * best first, are merged into fits / keys (nsym bytes each), of which *kept
 * are already filled. Returns the number of keys that decoded within max_bad,
 * or -1 when out of memory or the input is invalid. */
EXPORT int64_t cct_morse_search(const MorseCipher *c, int64_t first, int64_t count, int32_t max_bad, int32_t keep,
                                double *fits, uint8_t *keys, int32_t *kept) {
    MorseWork w;
    int permutation = c->unit == 2, nsym = c->nsym;
    int64_t total = permutation ? 362880 : 59049;
    if (c->unit > 2 || nsym != (permutation ? 9 : 10) || first < 0 || keep < 1 || !morse_init(&w, c)) return -1;
    uint8_t key[10];
    if (permutation) {
        int64_t rest = first % total, size = total;
        uint8_t pool[9] = {0, 1, 2, 3, 4, 5, 6, 7, 8};
        for (int s = 0; s < 9; s++) {
            size /= 9 - s;
            int k = (int)(rest / size);
            rest %= size;
            key[s] = pool[k];
            memmove(pool + k, pool + k + 1, (size_t)(8 - s - k));
        }
    }
    int64_t valid = 0, end = count < total - first ? first + count : total;
    for (int64_t index = first; index < end; index++) {
        if (permutation) { if (index > first) morse_next_permutation(key, 9); }
        else { int64_t rest = index; for (int s = 9; s >= 0; s--) { key[s] = (uint8_t)(rest % 3); rest /= 3; } }
        int same = 0, last = -1;
        for (int s = 0; s < nsym && !same; s++) if (!w.is_present[s]) {
            same = permutation ? key[s] < last : key[s] != 0;
            last = key[s];
        }
        if (same) continue;
        double fitness = morse_fitness(&w, key, max_bad);
        if (fitness <= -9999.0) continue;
        valid++;
        int at = *kept;
        while (at > 0 && fits[at - 1] < fitness) at--;
        if (at >= keep) continue;
        if (*kept < keep) (*kept)++;
        memmove(fits + at + 1, fits + at, (size_t)(*kept - 1 - at) * sizeof *fits);
        memmove(keys + (size_t)(at + 1) * nsym, keys + (size_t)at * nsym, (size_t)(*kept - 1 - at) * nsym);
        fits[at] = fitness;
        memcpy(keys + (size_t)at * nsym, key, (size_t)nsym);
    }
    free(w.letters);
    return valid;
}

/* ---- annealing (Fractionated Morse) */

/* Reset the state for a run of `iterations` moves cooling from t_start to
 * t_end. The caller fills state->key with a permutation of the 26 triples. */
EXPORT void cct_morse_init(MorseState *st, uint64_t seed, int64_t iterations, double t_start, double t_end) {
    Rng r;
    rng_seed(&r, seed);
    memcpy(st->rng, r.s, sizeof r.s);
    st->iterations = iterations > 0 ? iterations : 1;
    st->temp = t_start;
    st->ratio = cct_cooling_ratio(t_start, t_end, st->iterations);
    st->step = 0;
    st->started = 0;
    st->current_score = st->best_score = -1e300;
}

static int morse_valid_key(const MorseCipher *c, const uint8_t *key) {
    for (int s = 0; s < c->nsym; s++) if (key[s] >= 27) return 0;
    return 1;
}

/* Up to max_steps moves, each swapping the triples of a cipher letter that
 * occurs and of any other; returns the number done (0 once the run is over),
 * or -1 when out of memory or the input is invalid. */
EXPORT int64_t cct_morse_anneal(const MorseCipher *c, int64_t max_steps, MorseState *st) {
    MorseWork w;
    if (!morse_init(&w, c) || c->nsym < 2 || !morse_valid_key(c, st->key)) { free(w.letters); return -1; }
    Rng r;
    memcpy(r.s, st->rng, sizeof r.s);
    if (!st->started) {
        st->current_score = st->best_score = morse_fitness(&w, st->key, INT32_MAX);
        memcpy(st->best, st->key, sizeof st->best);
        st->started = 1;
    }
    int64_t done = 0;
    for (; done < max_steps && st->step < st->iterations; done++) {
        int a = w.present[rng_below(&r, w.npresent)], b = rng_below(&r, c->nsym - 1);
        if (b >= a) b++;
        uint8_t t = st->key[a]; st->key[a] = st->key[b]; st->key[b] = t;
        double score = morse_fitness(&w, st->key, INT32_MAX);
        if (cct_accept(&r, score - st->current_score, st->temp)) {
            st->current_score = score;
            if (score > st->best_score) { st->best_score = score; memcpy(st->best, st->key, sizeof st->best); }
        } else { st->key[b] = st->key[a]; st->key[a] = t; }
        st->temp *= st->ratio;
        st->step++;
    }
    memcpy(st->rng, r.s, sizeof r.s);
    free(w.letters);
    return done;
}

/* Hill-climb st->best over every swap for up to max_rounds passes. Returns the
 * final fitness (also in best_score), or -9999 on an invalid input. */
EXPORT double cct_morse_polish(const MorseCipher *c, int32_t max_rounds, MorseState *st) {
    MorseWork w;
    if (!morse_init(&w, c) || !morse_valid_key(c, st->best)) { free(w.letters); return -9999.0; }
    uint8_t *key = st->best;
    double best = morse_fitness(&w, key, INT32_MAX);
    for (int32_t round = 0, improved = 1; round < max_rounds && improved; round++) {
        improved = 0;
        for (int a = 0; a < c->nsym; a++) for (int b = a + 1; b < c->nsym; b++) {
            uint8_t t = key[a]; key[a] = key[b]; key[b] = t;
            double score = morse_fitness(&w, key, INT32_MAX);
            if (score > best + 1e-12) { best = score; improved = 1; }
            else { key[b] = key[a]; key[a] = t; }
        }
    }
    free(w.letters);
    st->best_score = best;
    return best;
}
