/* Word breaks for a text without spaces (ngram_scoring.add_spaces).
 *
 * The text is modelled as " " + letters, with a space or not before every
 * letter but the first, + " ". The spacing kept is the one with the highest
 * mean n-gram score (a table over an alphabet that has a space); ties go to
 * fewer spaces, then to the path met first.
 *
 * Dynamic programme over the letters. A state is (spaces inserted so far,
 * which of the last size-1 symbols are spaces): the letters are fixed, so that
 * pattern gives the whole n-gram suffix, and the number of spaces fixes the
 * number of n-grams, so states can be merged on their total. Bit b of a
 * pattern is the symbol b places from the end; the last symbol is always a
 * letter and two spaces never meet, which leaves 5 patterns for 5-grams and 8
 * for 6-grams. n letters need patterns * n * (n + 1) / 2 states, one byte each
 * for the way back.
 *
 * Ties: states are visited in the order in which they were first reached, "no
 * space" before "space", and a total is replaced only by a higher one. This is
 * the order of the Python dictionaries of the version this engine replaced
 * (tests/test_c_spacing.py keeps it as the reference).
 */
#include "cct_common.h"

typedef struct { int32_t spaces, pattern; } State;          /* pattern: index into Patterns */

typedef struct {
    int symbols;                                            /* m = size - 1 */
    int32_t count;
    int32_t *bits;                                          /* index -> pattern bits */
    int32_t *index;                                         /* bits >> 1 -> index (bit 0 is never set) */
} Patterns;

static int make_patterns(Patterns *p, int symbols) {
    int32_t dense = symbols > 1 ? (int32_t)1 << (symbols - 1) : 1;
    p->symbols = symbols;
    p->count = 0;
    p->bits = malloc(sizeof(int32_t) * (size_t)dense);
    p->index = malloc(sizeof(int32_t) * (size_t)dense);
    if (!p->bits || !p->index) return 0;
    for (int32_t j = 0; j < dense; j++)
        if (!(j & (j >> 1))) { p->index[j] = p->count; p->bits[p->count++] = j << 1; }
    return 1;
}

/* The table index of the `symbols` symbols that end with letter `last`. Places
 * before the start of the text count 0, as in an index built up from 0. */
static int64_t suffix_index(const int32_t *codes, int32_t last, int32_t bits, int symbols, int32_t alphabet,
                            int32_t space) {
    int64_t value = 0, weight = 1;
    for (int b = 0; b < symbols; b++, weight *= alphabet) {
        if (bits >> b & 1) value += weight * space;
        else if (last >= 0) value += weight * codes[last--];
    }
    return value;
}

/* codes: n letters as positions in the alphabet; space: the position of the
 * space. before[i] becomes 1 where a space goes before letter i. Returns the
 * number of spaces, or -1 when out of memory. size 1-31. */
EXPORT int32_t cct_add_spaces(const int32_t *codes, int32_t n, const uint8_t *scores, int32_t size,
                              int32_t alphabet, int32_t space, uint8_t *before) {
    if (n <= 0) return 0;
    const int m = size - 1;
    const int64_t mask = ((int64_t)1 << m) - 1;
    int64_t modulus = 1;                                    /* alphabet^(size - 1) */
    for (int i = 0; i < m; i++) modulus *= alphabet;

    Patterns pat = {0};
    uint8_t *history = NULL;                                /* the way back: letter i starts at P * i * (i + 1) / 2 */
    int32_t *total = NULL, *next_total = NULL, *gain = NULL, *to = NULL, result = -1;
    uint8_t *dropped = NULL;
    State *order = NULL, *next_order = NULL;
    if (!make_patterns(&pat, m)) goto done;
    const int32_t P = pat.count;
    const double states = (double)P * n * (n + 1.0) / 2;
    if (states > (double)(SIZE_MAX / 4)) goto done;
    history = malloc((size_t)states);
    if (!history) goto done;                                /* by far the largest: ask for it first */
    total = malloc(sizeof(int32_t) * (size_t)n * P);
    next_total = malloc(sizeof(int32_t) * (size_t)n * P);
    order = malloc(sizeof(State) * (size_t)n * P);
    next_order = malloc(sizeof(State) * (size_t)n * P);
    gain = malloc(sizeof(int32_t) * 3 * (size_t)P);
    to = malloc(sizeof(int32_t) * 2 * (size_t)P);
    dropped = malloc(2 * (size_t)P);
    if (!total || !next_total || !order || !next_order || !gain || !to || !dropped) goto done;

    /* A letter shifts the pattern by one place, a space and a letter by two:
     * the new pattern and the one or two bits that fall off the end. */
    for (int32_t p = 0; p < P; p++)
        for (int s = 0; s < 2; s++) {
            int64_t shifted = s ? ((int64_t)pat.bits[p] << 2) | 2 : (int64_t)pat.bits[p] << 1;
            to[2 * p + s] = pat.index[(shifted & mask) >> 1];
            dropped[2 * p + s] = (uint8_t)((shifted >> m) << 1 | s);
        }

    /* The space before the text and the first letter. */
    int32_t first = size == 1 ? scores[space] : 0;
    if (size <= 2) first += scores[space % modulus * alphabet + codes[0]];
    order[0] = (State){0, pat.index[(2 & mask) >> 1]};
    total[order[0].pattern] = first;
    int32_t count = 1;

    for (int32_t i = 1; i < n; i++) {
        for (int32_t p = 0; p < P; p++) {
            int64_t row = suffix_index(codes, i - 1, pat.bits[p], m, alphabet, space) * alphabet;
            gain[3 * p] = scores[row + codes[i]];                                     /* the letter */
            gain[3 * p + 1] = scores[row + space];                                    /* a space */
            gain[3 * p + 2] = scores[(row + space) % modulus * alphabet + codes[i]];  /* the letter after it */
        }
        uint8_t *back = history + (size_t)P * ((size_t)i * ((size_t)i + 1) / 2);
        int32_t next_count = 0;
        for (size_t s = 0; s < (size_t)(i + 1) * P; s++) next_total[s] = -1;
        for (int32_t q = 0; q < count; q++) {
            const State state = order[q];
            const int32_t *g = gain + 3 * state.pattern;
            const int32_t so_far = total[(size_t)state.spaces * P + state.pattern];
            /* near the start of the text the n-grams are not complete yet */
            const int32_t symbols = 1 + i + state.spaces;
            const int32_t one = symbols + 1 >= size ? g[0] : 0;
            const int32_t two = (symbols + 1 >= size ? g[1] : 0) + (symbols + 2 >= size ? g[2] : 0);
            for (int s = 0; s < 2; s++) {
                const int32_t score = so_far + (s ? two : one);
                const State target = {state.spaces + s, to[2 * state.pattern + s]};
                const size_t slot = (size_t)target.spaces * P + target.pattern;
                if (score > next_total[slot]) {
                    if (next_total[slot] < 0) next_order[next_count++] = target;
                    next_total[slot] = score;
                    back[slot] = dropped[2 * state.pattern + s];
                }
            }
        }
        int32_t *t = total; total = next_total; next_total = t;
        State *o = order; order = next_order; next_order = o;
        count = next_count;
    }

    /* The space after the text; the first best (mean score, fewer spaces). */
    State best = order[0];
    double best_mean = -1.0;
    for (int32_t q = 0; q < count; q++) {
        const State state = order[q];
        int32_t score = total[(size_t)state.spaces * P + state.pattern];
        const int64_t ngrams = (int64_t)n + state.spaces + 3 - size;
        if (ngrams > 0)
            score += scores[suffix_index(codes, n - 1, pat.bits[state.pattern], m, alphabet, space) * alphabet + space];
        const double mean = ngrams > 0 ? (double)score / (double)ngrams : 0.0;
        if (mean > best_mean || (mean == best_mean && state.spaces < best.spaces)) { best = state; best_mean = mean; }
    }

    result = best.spaces;
    before[0] = 0;
    for (int32_t i = n - 1; i > 0; i--) {
        const uint8_t step = history[(size_t)P * ((size_t)i * ((size_t)i + 1) / 2 + best.spaces) + best.pattern];
        const int64_t shifted = pat.bits[best.pattern] | (int64_t)(step >> 1) << m;
        before[i] = step & 1;
        best.spaces -= step & 1;
        best.pattern = pat.index[(shifted >> (1 + (step & 1))) >> 1];
    }
done:
    free(pat.bits); free(pat.index); free(history); free(total); free(next_total); free(gain); free(to);
    free(dropped); free(order); free(next_order);
    return result;
}
