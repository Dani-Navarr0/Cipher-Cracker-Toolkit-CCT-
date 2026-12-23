/* Square-key ciphers: Playfair, Four-square, Two-Square, Bifid/Trifid (fractionation).
 *
 * Whole simulated-annealing runs over the key square(s), with the toolkit's
 * fitness (cct_fitness: mean n-gram score x letter_entropy^weight, entropy
 * recomputed every step since these ciphers change letter counts), geometric
 * cooling (cct_cooling_ratio), the acceptance rule cct_accept and a final
 * hill-climb polish over every single swap.
 * Runs are chunked: cct_dg_anneal does up to max_steps moves and keeps all of
 * its state (keys, scores, temperature, step, RNG) in DgState, so Python can
 * show progress and stop on Ctrl+C between chunks.
 *
 * Plus the one-shot decrypts (cct_fraction_decrypt, cct_foursquare_decrypt,
 * cct_dg_score) and the Playfair keyword (dictionary) scorer. */
#include "cct_common.h"

#define DG_MAXSYM 36
enum { DG_PLAYFAIR = 0, DG_FOURSQUARE = 1, DG_FRACTION = 2, DG_TWOSQUARE = 3 };

/* The cipher being attacked (mirrored by native/digraphic.py). */
typedef struct {
    int32_t kind;            /* DG_PLAYFAIR, DG_FOURSQUARE, DG_FRACTION or DG_TWOSQUARE */
    int32_t n;               /* cipher symbols (pair ciphers: even) */
    const uint8_t *cipher;   /* symbol indices 0..nsym-1 */
    int32_t period;          /* fractionation block length (0 = whole text) */
    int32_t dims, side;      /* fractionation: 2/5 (Bifid) or 3/3 (Trifid) */
    int32_t nsym;            /* symbols per key: 25 (27 for Trifid) */
    const uint8_t *to_az;    /* plaintext symbol -> letter code 0-25 */
    const uint8_t *scores;   /* n-gram table */
    int32_t size;            /* n-gram length */
    double weight;           /* entropy weight (0.5) */
} DgCipher;

/* Resumable annealing state. Keys are cell -> symbol (Four-square: [0] the
 * top-right square, [1] the bottom-left square; Two-Square: [0] the top square,
 * [1] the bottom square). */
typedef struct {
    uint8_t current[2][DG_MAXSYM];
    uint8_t best[2][DG_MAXSYM];
    double current_score, best_score, temp, ratio;
    int64_t step, iterations;
    uint64_t rng[4];
    int32_t started;
} DgState;

typedef struct {
    const DgCipher *c;
    uint8_t *plain, *az, *trial, *seq;   /* az: letters of the accepted key; trial: of the proposed key */
    int32_t *differ;                     /* positions where trial and az differ */
    int32_t *where;                      /* fractionation: fraction_sources() */
    uint8_t (*pair)[2];                  /* the pair ciphers: pair_table() */
    uint8_t *win, *trial_win;            /* n-gram score of each window of az / trial (full rescore) */
    int32_t full;                        /* the trial was rescored in full (trial_win is valid) */
    int32_t *changed, nchanged;          /* windows whose trial score differs ... */
    uint8_t *changed_score;              /* ... and their trial scores */
    uint8_t pos[2][DG_MAXSYM];           /* symbol -> cell */
    int64_t total, trial_total;          /* n-gram totals of az / trial */
    int32_t counts[26], trial_counts[26];
    double *term;                        /* term[k] = p log2 p with p = k / n */
} DgWork;

static int dg_keys(const DgCipher *c) { return c->kind == DG_FOURSQUARE || c->kind == DG_TWOSQUARE ? 2 : 1; }

/* ---- decryption. What does not depend on the key (which coordinates or cells a
 * letter comes from) is tabulated once per run, so a trial key costs only table
 * look-ups: no divisions and no branches on the letters. */

/* where[dims * i + j]: place in the ciphertext's coordinate stream (dims per
 * symbol, in order) of coordinate j of plaintext symbol i. */
static void fraction_sources(int32_t n, int32_t period, int32_t dims, int32_t *where) {
    int32_t block = period > 0 ? period : n;
    for (int32_t b = 0; b < n; b += block) {
        int32_t len = n - b < block ? n - b : block;
        for (int32_t k = 0; k < len; k++)
            for (int32_t j = 0; j < dims; j++) where[(b + k) * dims + j] = b * dims + j * len + k;
    }
}

/* Fractionation decryption (see cct_fraction_decrypt): out[i] = grid[cell of plaintext
 * symbol i]. seq: n * dims + 1 bytes of work space. */
static void fraction_decrypt(const uint8_t *cipher, int32_t n, int32_t dims, int32_t side, const uint8_t *cell_of,
                             const uint8_t *grid, const int32_t *where, uint8_t *out, uint8_t *seq) {
    int32_t nsym = 1;
    uint8_t digit[DG_MAXSYM][4] = {{0}};     /* the coordinates of every symbol under this key */
    for (int32_t j = 0; j < dims; j++) nsym *= side;
    for (int32_t s = 0; s < nsym; s++) {
        int32_t cell = cell_of[s];
        for (int32_t j = dims - 1; j >= 0; j--) { digit[s][j] = (uint8_t)(cell % side); cell /= side; }
    }
    if (dims == 2) {
        for (int32_t i = 0; i < n; i++) memcpy(seq + 2 * i, digit[cipher[i]], 2);
        for (int32_t i = 0; i < n; i++) out[i] = grid[seq[where[2 * i]] * side + seq[where[2 * i + 1]]];
    } else {                                 /* dims 3; the fourth byte is overwritten by the next symbol */
        for (int32_t i = 0; i < n; i++) memcpy(seq + 3 * i, digit[cipher[i]], 4);
        for (int32_t i = 0; i < n; i++)
            out[i] = grid[(seq[where[3 * i]] * side + seq[where[3 * i + 1]]) * side + seq[where[3 * i + 2]]];
    }
}

/* pair[a * dim * dim + b]: the two plaintext cells of a ciphertext pair whose letters
 * are in cells a and b. Playfair: same row, the letters to the left; same column, the
 * letters above; otherwise the rectangle's other corners. Four-square (a in the
 * top-right square, b in the bottom-left): cells of the plain squares. Two-Square (a in
 * the top square, b in the bottom one): the same corners, the first in the top square,
 * the second in the bottom one. The other forms are read this way too (two_square.py). */
static void pair_table(int32_t kind, int dim, uint8_t (*pair)[2]) {
    for (int a = 0; a < dim * dim; a++)
        for (int b = 0; b < dim * dim; b++) {
            int ra = a / dim, ca = a % dim, rb = b / dim, cb = b % dim, first = ra * dim + cb, second = rb * dim + ca;
            if (kind == DG_PLAYFAIR && ra == rb) {
                first = ra * dim + (ca + dim - 1) % dim;
                second = rb * dim + (cb + dim - 1) % dim;
            } else if (kind == DG_PLAYFAIR && ca == cb) {
                first = ((ra + dim - 1) % dim) * dim + ca;
                second = ((rb + dim - 1) % dim) * dim + cb;
            }
            pair[a * dim * dim + b][0] = (uint8_t)first;
            pair[a * dim * dim + b][1] = (uint8_t)second;
        }
}

/* Playfair (pos1 = pos2) and Four-square decryption: pos1/pos2 give the cell of the
 * first/second letter of each pair, grid the output for a plaintext cell. */
static void pair_decrypt(const uint8_t *cipher, int32_t n, int nsym, const uint8_t (*pair)[2], const uint8_t *pos1,
                         const uint8_t *pos2, const uint8_t *grid, uint8_t *out) {
    for (int32_t i = 0; i + 1 < n; i += 2) {
        const uint8_t *cells = pair[pos1[cipher[i]] * nsym + pos2[cipher[i + 1]]];
        out[i] = grid[cells[0]];
        out[i + 1] = grid[cells[1]];
    }
}

static int dg_work_init(DgWork *w, const DgCipher *c) {
    size_t n = (size_t)(c->n > 0 ? c->n : 1);
    memset(w, 0, sizeof *w);
    w->c = c;
    w->plain = (uint8_t *)calloc(n, 1);  /* zeroed: a pair cipher leaves a stray last letter unset */
    w->az = (uint8_t *)calloc(n, 1);
    w->trial = (uint8_t *)calloc(n, 1);
    w->seq = (uint8_t *)malloc(n * 3 + 3);
    w->win = (uint8_t *)malloc(n);
    w->trial_win = (uint8_t *)malloc(n);
    w->changed = (int32_t *)malloc(n * sizeof(int32_t));
    w->changed_score = (uint8_t *)malloc(n);
    w->differ = (int32_t *)malloc(n * sizeof(int32_t));
    w->term = (double *)malloc((n + 1) * sizeof(double));
    if (c->kind == DG_FRACTION) w->where = (int32_t *)malloc(n * (size_t)c->dims * sizeof(int32_t));
    else w->pair = malloc(25 * 25 * sizeof *w->pair);
    if (!w->term || !(w->where || w->pair)) return 0;
    w->term[0] = 0.0;
    for (size_t k = 1; k <= n; k++) { double p = (double)k / (double)n; w->term[k] = p * log2(p); }
    if (w->where) fraction_sources(c->n, c->period, c->dims, w->where);
    else pair_table(c->kind, 5, w->pair);
    return w->plain && w->az && w->trial && w->seq && w->win && w->trial_win && w->changed && w->changed_score &&
           w->differ;
}

static void dg_work_free(DgWork *w) {
    free(w->plain); free(w->az); free(w->trial); free(w->seq); free(w->win); free(w->trial_win); free(w->changed); free(w->changed_score); free(w->term);
    free(w->differ); free(w->where); free(w->pair);
}

/* Two-Square: as Four-square, but each plaintext letter comes from its own key square.
 * A function of its own, called on a branch marked unlikely: written into dg_decrypt it
 * slowed the other kinds by 1-3% (measured in CPU cycles). */
static __attribute__((noinline)) void twosquare_decrypt(DgWork *w, uint8_t keys[2][DG_MAXSYM], int letters,
                                                        uint8_t *out) {
    const DgCipher *c = w->c;
    uint8_t grid[2][DG_MAXSYM];
    for (int k = 0; k < 2; k++)
        for (int cell = 0; cell < c->nsym; cell++) {
            w->pos[k][keys[k][cell]] = (uint8_t)cell;
            grid[k][cell] = letters ? c->to_az[keys[k][cell]] : keys[k][cell];
        }
    for (int32_t i = 0; i + 1 < c->n; i += 2) {
        const uint8_t *cells = w->pair[w->pos[0][c->cipher[i]] * c->nsym + w->pos[1][c->cipher[i + 1]]];
        out[i] = grid[0][cells[0]];
        out[i + 1] = grid[1][cells[1]];
    }
}

/* Decrypt with keys into `out`: letter codes 0-25, or the plaintext symbols. */
static void dg_decrypt(DgWork *w, uint8_t keys[2][DG_MAXSYM], int letters, uint8_t *out) {
    const DgCipher *c = w->c;
    if (__builtin_expect(c->kind == DG_TWOSQUARE, 0)) { twosquare_decrypt(w, keys, letters, out); return; }
    uint8_t grid[DG_MAXSYM];                 /* what a plaintext cell stands for */
    int nkeys = c->kind == DG_FOURSQUARE ? 2 : 1;
    for (int k = 0; k < nkeys; k++)
        for (int cell = 0; cell < c->nsym; cell++) w->pos[k][keys[k][cell]] = (uint8_t)cell;
    for (int cell = 0; cell < c->nsym; cell++) {
        uint8_t symbol = c->kind == DG_FOURSQUARE ? (uint8_t)cell : keys[0][cell];
        grid[cell] = letters ? c->to_az[symbol] : symbol;
    }
    if (c->kind == DG_FRACTION)
        fraction_decrypt(c->cipher, c->n, c->dims, c->side, w->pos[0], grid, w->where, out, w->seq);
    else pair_decrypt(c->cipher, c->n, c->nsym, (const uint8_t (*)[2])w->pair, w->pos[0], w->pos[nkeys - 1], grid, out);
}

static inline int64_t dg_gram(const uint8_t *az, int32_t at, int size) {
    int64_t index = 0;
    for (int k = 0; k < size; k++) index = index * 26 + az[at + k];
    return index;
}

/* cct_fitness from an n-gram total and letter counts (same arithmetic as
 * cct_fitness / cct_entropy_factor, so the value is identical). */
static double dg_fitness(const DgWork *w, int64_t total, const int32_t *counts) {
    const DgCipher *c = w->c;
    int32_t n = c->n, count = n - c->size + 1;
    if (count <= 0) return -9999.0;
    double entropy = 0.0;
    for (int k = 0; k < 26; k++) if (counts[k]) entropy -= w->term[counts[k]];
    return (double)total / count * pow(entropy, c->weight);
}

/* Score keys from scratch and make them the accepted state (w->az, total, counts). */
static double dg_full(DgWork *w, uint8_t keys[2][DG_MAXSYM]) {
    const DgCipher *c = w->c;
    dg_decrypt(w, keys, 0, w->plain);
    memset(w->counts, 0, sizeof w->counts);
    for (int32_t i = 0; i < c->n; i++) { w->az[i] = c->to_az[w->plain[i]]; w->counts[w->az[i]]++; }
    w->total = 0;
    for (int32_t at = 0; at + c->size <= c->n; at++) {
        w->win[at] = c->scores[dg_gram(w->az, at, c->size)];
        w->total += w->win[at];
    }
    return dg_fitness(w, w->total, w->counts);
}

/* Score proposed keys into w->trial. When few letters differ from the
 * accepted plaintext, only the n-grams that cover them are rescored (the
 * accepted windows' scores are cached in w->win); when many differ, every
 * window is rescored (DG_FULL_SHARE: the share of windows above which that is
 * cheaper). Either way the total is the exact integer sum. dg_take() accepts. */
#ifndef DG_FULL_SHARE
#define DG_FULL_SHARE 0.5
#endif
static double dg_try(DgWork *w, uint8_t keys[2][DG_MAXSYM]) {
    const DgCipher *c = w->c;
    int32_t n = c->n, size = c->size, last = n - size;   /* last window start */
    const uint8_t *scores = c->scores, *old = w->az;
    uint8_t *az = w->trial;
    int32_t differ = 0;
    w->nchanged = 0;
    w->full = 0;
    dg_decrypt(w, keys, 1, az);
    for (int32_t i = 0; i < n; i++) { w->differ[differ] = i; differ += az[i] != old[i]; }   /* no branch to mispredict */
    memcpy(w->trial_counts, w->counts, sizeof w->counts);
    for (int32_t k = 0; k < differ; k++) {
        w->trial_counts[old[w->differ[k]]]--;
        w->trial_counts[az[w->differ[k]]]++;
    }
    int64_t total = w->total, modulus = cct_ngram_modulus(size), index = 0;
    if (last >= 0 && differ) {
        if ((double)differ * size > DG_FULL_SHARE * (last + 1)) {
            total = 0;
            for (int32_t i = 0; i < size - 1; i++) index = index * 26 + az[i];
            for (int32_t i = size - 1; i < n; i++) {
                index = index * 26 + az[i];
                total += w->trial_win[i - size + 1] = scores[index];
                index -= az[i - size + 1] * modulus;      /* drop the oldest letter */
            }
            w->full = 1;
        } else {
            int32_t next = 0, ready = -1;                 /* first window not yet rescored; window `index` is ready for */
            for (int32_t k = 0; k < differ; k++) {
                int32_t i = w->differ[k], lo = i - size + 1, hi = i < last ? i : last;
                if (lo < next) lo = next;
                if (lo > hi) continue;
                if (lo != ready) index = dg_gram(az, lo, size - 1);
                for (int32_t at = lo; at <= hi; at++) {
                    index = index * 26 + az[at + size - 1];
                    uint8_t value = scores[index];
                    index -= az[at] * modulus;
                    total += (int64_t)value - w->win[at];
                    w->changed[w->nchanged] = at;
                    w->changed_score[w->nchanged++] = value;
                }
                next = ready = hi + 1;
            }
        }
    }
    w->trial_total = total;
    return dg_fitness(w, total, w->trial_counts);
}

static void dg_take(DgWork *w) {
    uint8_t *t = w->az; w->az = w->trial; w->trial = t;
    w->total = w->trial_total;
    memcpy(w->counts, w->trial_counts, sizeof w->counts);
    if (w->full) { t = w->win; w->win = w->trial_win; w->trial_win = t; }
    else for (int32_t k = 0; k < w->nchanged; k++) w->win[w->changed[k]] = w->changed_score[k];
}

static inline void dg_pair(Rng *r, int count, int *i, int *j) {
    *i = rng_below(r, count);
    *j = rng_below(r, count - 1);
    if (*j >= *i) (*j)++;
}

/* One random move (playfair_anneal's move mix for Playfair; a swap of two
 * cells of one key otherwise). */
static void dg_move(const DgCipher *c, uint8_t keys[2][DG_MAXSYM], Rng *r) {
    int i, j;
    if (c->kind != DG_PLAYFAIR) {
        int k = dg_keys(c) == 2 ? rng_below(r, 2) : 0;
        dg_pair(r, c->nsym, &i, &j);
        uint8_t t = keys[k][i]; keys[k][i] = keys[k][j]; keys[k][j] = t;
        return;
    }
    uint8_t *g = keys[0], copy[25];
    double roll = rng_double(r);
    if (roll < 0.9) {                       /* swap two letters */
        dg_pair(r, 25, &i, &j);
        uint8_t t = g[i]; g[i] = g[j]; g[j] = t;
    } else if (roll < 0.94) {               /* swap two rows */
        dg_pair(r, 5, &i, &j);
        for (int col = 0; col < 5; col++) { uint8_t t = g[i * 5 + col]; g[i * 5 + col] = g[j * 5 + col]; g[j * 5 + col] = t; }
    } else if (roll < 0.98) {               /* swap two columns */
        dg_pair(r, 5, &i, &j);
        for (int row = 0; row < 5; row++) { uint8_t t = g[row * 5 + i]; g[row * 5 + i] = g[row * 5 + j]; g[row * 5 + j] = t; }
    } else {
        memcpy(copy, g, 25);
        for (int row = 0; row < 5; row++)
            for (int col = 0; col < 5; col++) {
                if (roll < 0.99) g[row * 5 + col] = copy[(4 - row) * 5 + col];          /* flip top-bottom */
                else if (roll < 0.995) g[row * 5 + col] = copy[row * 5 + (4 - col)];    /* flip left-right */
                else g[row * 5 + col] = copy[col * 5 + row];                            /* transpose */
            }
    }
}

/* Reset the state for a run of `iterations` moves cooling from t_start to t_end.
 * The caller fills state->current with the starting key(s) afterwards. */
EXPORT void cct_dg_init(DgState *st, uint64_t seed, int64_t iterations, double t_start, double t_end) {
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

/* Up to max_steps annealing moves; returns the number done (0 once the run is
 * over, or -1 when out of memory). */
EXPORT int64_t cct_dg_anneal(const DgCipher *c, int64_t max_steps, DgState *st) {
    DgWork w;
    if (!dg_work_init(&w, c)) { dg_work_free(&w); return -1; }
    Rng r;
    memcpy(r.s, st->rng, sizeof r.s);
    double start = dg_full(&w, st->current);
    if (!st->started) {
        st->current_score = st->best_score = start;
        memcpy(st->best, st->current, sizeof st->best);
        st->started = 1;
    }
    uint8_t saved[2][DG_MAXSYM];
    int64_t done = 0;
    while (done < max_steps && st->step < st->iterations) {
        memcpy(saved, st->current, sizeof saved);
        dg_move(c, st->current, &r);
        double score = dg_try(&w, st->current);
        if (cct_accept(&r, score - st->current_score, st->temp)) {
            dg_take(&w);
            st->current_score = score;
            if (score > st->best_score) {
                st->best_score = score;
                memcpy(st->best, st->current, sizeof st->best);
            }
        } else {
            memcpy(st->current, saved, sizeof saved);
        }
        st->temp *= st->ratio;
        st->step++;
        done++;
    }
    memcpy(st->rng, r.s, sizeof r.s);
    dg_work_free(&w);
    return done;
}

/* Hill-climb polish of state->best over every single swap of two cells (each
 * key in turn), keeping a swap only if it raises the fitness by more than
 * 1e-12, for up to max_rounds passes. Returns the final
 * fitness (also stored in best_score). */
EXPORT double cct_dg_polish(const DgCipher *c, int32_t max_rounds, DgState *st) {
    DgWork w;
    if (!dg_work_init(&w, c)) { dg_work_free(&w); return st->best_score; }
    double score = dg_full(&w, st->best);
    int nkeys = dg_keys(c);
    for (int32_t round = 0; round < max_rounds; round++) {
        int improved = 0;
        for (int k = 0; k < nkeys; k++)
            for (int i = 0; i < c->nsym; i++)
                for (int j = i + 1; j < c->nsym; j++) {
                    uint8_t *g = st->best[k], t = g[i];
                    g[i] = g[j]; g[j] = t;
                    double s = dg_try(&w, st->best);
                    if (s > score + 1e-12) { dg_take(&w); score = s; improved = 1; }
                    else { t = g[i]; g[i] = g[j]; g[j] = t; }
                }
        if (!improved) break;
    }
    score = dg_full(&w, st->best);   /* recomputed from scratch (equal to the running value) */
    st->best_score = score;
    dg_work_free(&w);
    return score;
}

/* One-shot: fitness of key0 (and key1 for Four-square and Two-Square); the plaintext symbols
 * go to `out` when it is not NULL. */
EXPORT double cct_dg_score(const DgCipher *c, const uint8_t *key0, const uint8_t *key1, uint8_t *out) {
    DgWork w;
    if (!dg_work_init(&w, c)) { dg_work_free(&w); return -9999.0; }
    uint8_t keys[2][DG_MAXSYM];
    memset(keys, 0, sizeof keys);
    memcpy(keys[0], key0, (size_t)c->nsym);
    if (key1) memcpy(keys[1], key1, (size_t)c->nsym);
    double score = dg_full(&w, keys);
    if (out) memcpy(out, w.plain, (size_t)c->n);
    dg_work_free(&w);
    return score;
}

/* Fractionation (Bifid: dims 2, side 5; Trifid: dims 3, side 3) decryption.
 * cipher: symbol indices; cell_of[symbol] = cell (0..side^dims-1);
 * grid[cell] = symbol. Per block of `period` symbols (0 = whole text): the
 * cipher symbols' coordinates, in order, form dims rows of the block length;
 * plaintext symbol k has coordinates (row 0 [k], row 1 [k], ...). */
EXPORT void cct_fraction_decrypt(const uint8_t *cipher, int32_t n, int32_t period, int32_t dims, int32_t side,
                                 const uint8_t *cell_of, const uint8_t *grid, uint8_t *out) {
    uint8_t *seq = (uint8_t *)malloc((size_t)n * (size_t)dims + 1);
    int32_t *where = (int32_t *)malloc(((size_t)n * (size_t)dims + 1) * sizeof(int32_t));
    if (seq && where) {
        fraction_sources(n, period, dims, where);
        fraction_decrypt(cipher, n, dims, side, cell_of, grid, where, out, seq);
    }
    free(seq); free(where);
}

/* Four-square decryption. c1/c2: first and second letters of each ciphertext
 * pair as indices 0-24 in the 25-letter alphabet; tr_pos/bl_pos: position of
 * each letter in the top-right / bottom-left key square. Plaintext comes from
 * the plain squares: p1 = row(c1) * 5 + col(c2), p2 = row(c2) * 5 + col(c1). */
EXPORT void cct_foursquare_decrypt(const uint8_t *c1, const uint8_t *c2, int32_t pairs, const uint8_t *tr_pos,
                                   const uint8_t *bl_pos, uint8_t *out) {
    for (int32_t i = 0; i < pairs; i++) {
        int a = tr_pos[c1[i]], b = bl_pos[c2[i]];
        out[2 * i] = (uint8_t)((a / 5) * 5 + b % 5);
        out[2 * i + 1] = (uint8_t)((b / 5) * 5 + a % 5);
    }
}

/* Playfair keyword (dictionary) attack on a dim x dim square (dim 5 or 6).
 * cipher: n symbol indices (n even); words: keyword symbols, word w is
 * words[offsets[w] .. offsets[w+1]); its square is the keyword's distinct
 * symbols followed by the rest of the alphabet in order
 * (playfair.create_playfair_matrix). to_az: symbol -> letter code 0-25, or 255
 * for a symbol that is not a letter (dropped before scoring, as score_text
 * drops non-letters). For each word: fitness_out (cct_fitness of the letters),
 * ioc_out (index of coincidence of the letters) and crib_out (1 when every crib
 * occurs in the plaintext symbols; 0 when there are no cribs). */
EXPORT void cct_playfair_keywords(const uint8_t *cipher, int32_t n, int32_t dim, const uint8_t *to_az,
                                  const uint8_t *words, const int32_t *offsets, int32_t m, const uint8_t *scores,
                                  int32_t size, double weight, const uint8_t *cribs, const int32_t *crib_offsets,
                                  int32_t ncribs, double *fitness_out, double *ioc_out, uint8_t *crib_out) {
    int nsym = dim * dim;
    uint8_t *plain = (uint8_t *)malloc((size_t)n + 1), *az = (uint8_t *)malloc((size_t)n + 1);
    if (!plain || !az) { free(plain); free(az); return; }
    uint8_t grid[DG_MAXSYM], pos[DG_MAXSYM], seen[DG_MAXSYM], pair[DG_MAXSYM * DG_MAXSYM][2];
    pair_table(DG_PLAYFAIR, dim, pair);
    for (int32_t w = 0; w < m; w++) {
        int cells = 0;
        memset(seen, 0, sizeof seen);
        for (int32_t i = offsets[w]; i < offsets[w + 1]; i++) {
            uint8_t s = words[i];
            if (s < nsym && !seen[s]) { seen[s] = 1; grid[cells++] = s; }
        }
        for (int s = 0; s < nsym; s++) if (!seen[s]) grid[cells++] = (uint8_t)s;
        for (int cell = 0; cell < nsym; cell++) pos[grid[cell]] = (uint8_t)cell;
        pair_decrypt(cipher, n, nsym, (const uint8_t (*)[2])pair, pos, pos, grid, plain);
        int32_t letters = 0, counts[26] = {0};
        for (int32_t i = 0; i < n; i++) {
            uint8_t a = to_az[plain[i]];
            if (a < 26) { az[letters++] = a; counts[a]++; }
        }
        fitness_out[w] = cct_fitness(az, letters, scores, size, weight, -1.0);
        double ioc = 0.0;
        if (letters >= 2) {
            int64_t num = 0;
            for (int c = 0; c < 26; c++) num += (int64_t)counts[c] * (counts[c] - 1);
            ioc = (double)num / ((double)letters * (double)(letters - 1));
        }
        ioc_out[w] = ioc;
        int hit = ncribs > 0;
        for (int32_t k = 0; k < ncribs && hit; k++) {
            const uint8_t *crib = cribs + crib_offsets[k];
            int32_t len = crib_offsets[k + 1] - crib_offsets[k], found = 0;
            for (int32_t start = 0; start + len <= n && !found; start++) {
                int32_t i = 0;
                while (i < len && plain[start + i] == crib[i]) i++;
                found = i == len;
            }
            hit = found;
        }
        crib_out[w] = (uint8_t)hit;
    }
    free(plain);
    free(az);
}
