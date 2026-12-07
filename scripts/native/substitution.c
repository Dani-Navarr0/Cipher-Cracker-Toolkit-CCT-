/* Symbol substitution annealer: tool 13 (Substitution Solver), simple and
 * homophonic, on any cipher alphabet.
 *
 * The ciphertext is a sequence of symbol codes 0..nsym-1 (nsym <= 256), as
 * symbols.py tokenizes it: letters, digits, signs such as '+', or whole
 * numbers. It may be several ciphertexts that share one key (segments):
 * n-grams are scored inside each segment and never across a boundary.
 * The key gives every symbol a plaintext letter 0-25:
 *   one-to-one (nsym <= 26): a simple substitution. The key is a permutation
 *     of 26 slots (slots nsym..25 hold the letters no symbol uses); a move
 *     swaps the letters of a symbol that occurs and of any other slot;
 *   homophonic (any nsym): symbols may share a letter. A move gives a symbol
 *     that occurs another letter (80%), or swaps the letters of two symbols
 *     that occur (20%).
 * Fitness = annealing.Fitness over the segments: the n-gram total of every
 * window inside a segment / the number of such windows, x letter
 * entropy^weight. A one-to-one key keeps the letter counts, so its entropy
 * factor is the ciphertext's (fixed, computed like letter_entropy over the
 * symbol codes); a homophonic key changes them (recomputed, letter order).
 * With one segment this is annealing.Fitness exactly.
 * A move changes the letters at the occurrences of one or two symbols, so
 * only the windows over those positions are looked up again (window scores
 * are cached) and the letter counts are updated: a step costs about
 * occurrences x n-gram size, not the text length.
 * Annealing: geometric cooling (cct_cooling_ratio) and cct_accept; a run is
 * chunked (SubState keeps the keys, scores, temperature, step and generator)
 * so Python can show progress and stop on Ctrl+C between chunks; then a
 * hill-climb polish over every single move. */
#include "cct_common.h"

#define SUB_MAXSYM 256

/* The cipher being attacked (mirrored by native/substitution.py). */
typedef struct {
    int32_t n;               /* symbols, all segments together */
    const uint8_t *cipher;   /* symbol codes 0..nsym-1 */
    int32_t nsym;            /* alphabet size: 1-256 (one-to-one: 1-26) */
    int32_t nseg;            /* segments, >= 1 */
    const int32_t *seg_end;  /* seg_end[k]: end (exclusive) of segment k; increasing, the last is n */
    const uint8_t *scores;   /* n-gram table (26^size) */
    int32_t size;            /* n-gram length */
    double weight;           /* entropy weight */
    int32_t homophonic;      /* 0 one-to-one, 1 many-to-one */
} SubCipher;

/* Resumable annealing state. key[s] = plaintext letter of symbol s. */
typedef struct {
    uint8_t key[SUB_MAXSYM];
    uint8_t best[SUB_MAXSYM];
    double current_score, best_score, temp, ratio;
    int64_t step, iterations;
    uint64_t rng[4];
    int32_t started;
} SubState;

typedef struct {
    const SubCipher *c;
    int32_t nwin;                 /* window starts 0..nwin-1 (n - size + 1, or 0) */
    int64_t nvalid;               /* windows inside one segment */
    int32_t *occ_start, *occ;     /* occurrences of symbol s: occ[occ_start[s] .. occ_start[s+1]) */
    uint8_t *valid;               /* valid[w]: window w lies inside one segment */
    uint8_t *plain, *win;         /* letters of the current key; score of each window (0 if invalid) */
    int64_t total, trial_total;
    int32_t counts[26];
    double fixed;                 /* entropy factor of a one-to-one key, or -1 */
    double *term;                 /* term[k] = p log2 p with p = k / n */
    int32_t *stamp, tick;         /* windows already listed for this trial */
    int32_t *wlist, nw;           /* windows rescored by the trial ... */
    uint8_t *wnew;                /* ... and their trial scores */
    int32_t *changed, nchanged;   /* positions changed by the trial ... */
    uint8_t *saved;               /* ... and their letters before it */
    int32_t present[SUB_MAXSYM], npresent;
    uint8_t is_present[SUB_MAXSYM];
} SubWork;

static void sub_work_free(SubWork *w) {
    free(w->occ_start); free(w->occ); free(w->valid); free(w->plain); free(w->win); free(w->term);
    free(w->stamp); free(w->wlist); free(w->wnew); free(w->changed); free(w->saved);
}

static inline double sub_entropy_factor(const SubWork *w) {
    double entropy = 0.0;
    for (int k = 0; k < 26; k++) if (w->counts[k]) entropy -= w->term[w->counts[k]];
    return pow(entropy, w->c->weight);
}

static inline double sub_fitness(const SubWork *w, int64_t total, double factor) {
    if (w->nvalid <= 0) return -9999.0;
    return (double)total / (double)w->nvalid * factor;
}

static inline int32_t sub_window(const SubWork *w, int32_t at) {
    const SubCipher *c = w->c;
    int64_t index = 0;
    for (int k = 0; k < c->size; k++) index = index * 26 + w->plain[at + k];
    return c->scores[index];
}

/* Build the work arrays for `key`; returns 0 when out of memory or the input is invalid. */
static int sub_work_init(SubWork *w, const SubCipher *c, const uint8_t *key) {
    memset(w, 0, sizeof *w);
    w->c = c;
    int32_t n = c->n, size = c->size;
    if (n < 0 || size < 1 || c->nsym < 1 || c->nsym > SUB_MAXSYM || c->nseg < 1) return 0;
    if (!c->homophonic && c->nsym > 26) return 0;
    for (int32_t i = 0; i < n; i++) if (c->cipher[i] >= c->nsym) return 0;
    for (int32_t k = 0, prev = 0; k < c->nseg; k++) {
        if (c->seg_end[k] < prev || c->seg_end[k] > n) return 0;
        prev = c->seg_end[k];
    }
    if (c->seg_end[c->nseg - 1] != n) return 0;
    w->nwin = n >= size ? n - size + 1 : 0;
    size_t m = (size_t)(n > 0 ? n : 1), nw = (size_t)(w->nwin > 0 ? w->nwin : 1);
    w->occ_start = (int32_t *)calloc((size_t)c->nsym + 1, sizeof(int32_t));
    w->occ = (int32_t *)malloc(m * sizeof(int32_t));
    w->valid = (uint8_t *)calloc(nw, 1);
    w->plain = (uint8_t *)malloc(m);
    w->win = (uint8_t *)calloc(nw, 1);
    w->term = (double *)malloc((m + 1) * sizeof(double));
    w->stamp = (int32_t *)calloc(nw, sizeof(int32_t));
    w->wlist = (int32_t *)malloc(nw * sizeof(int32_t));
    w->wnew = (uint8_t *)malloc(nw);
    w->changed = (int32_t *)malloc(m * sizeof(int32_t));
    w->saved = (uint8_t *)malloc(m);
    if (!w->occ_start || !w->occ || !w->valid || !w->plain || !w->win || !w->term || !w->stamp || !w->wlist ||
        !w->wnew || !w->changed || !w->saved) return 0;
    /* occurrences of every symbol (counting sort) */
    for (int32_t i = 0; i < n; i++) w->occ_start[c->cipher[i] + 1]++;
    for (int s = 0; s < c->nsym; s++) w->occ_start[s + 1] += w->occ_start[s];
    {
        int32_t *fill = (int32_t *)malloc(((size_t)c->nsym + 1) * sizeof(int32_t));
        if (!fill) return 0;
        memcpy(fill, w->occ_start, ((size_t)c->nsym + 1) * sizeof(int32_t));
        for (int32_t i = 0; i < n; i++) w->occ[fill[c->cipher[i]]++] = i;
        free(fill);
    }
    w->npresent = 0;
    for (int s = 0; s < c->nsym; s++) {
        w->is_present[s] = w->occ_start[s + 1] > w->occ_start[s];
        if (w->is_present[s]) w->present[w->npresent++] = s;
    }
    /* windows inside a segment */
    for (int32_t k = 0, start = 0; k < c->nseg; k++) {
        int32_t end = c->seg_end[k];
        for (int32_t at = start; at + size <= end; at++) { w->valid[at] = 1; w->nvalid++; }
        start = end;
    }
    for (int32_t k = 1; k <= n; k++) { double p = (double)k / n; w->term[k] = p * log2(p); }
    /* letters, counts, window scores */
    for (int32_t i = 0; i < n; i++) { w->plain[i] = key[c->cipher[i]]; w->counts[w->plain[i]]++; }
    w->total = 0;
    for (int32_t at = 0; at < w->nwin; at++) if (w->valid[at]) { w->win[at] = (uint8_t)sub_window(w, at); w->total += w->win[at]; }
    w->fixed = -1.0;
    if (!c->homophonic) {
        /* letter_entropy(cipher codes) ** weight: the same terms in the same order (codes 0..nsym-1) */
        double entropy = 0.0;
        for (int s = 0; s < c->nsym; s++) {
            int32_t count = w->occ_start[s + 1] - w->occ_start[s];
            if (count) entropy -= w->term[count];
        }
        w->fixed = pow(entropy, c->weight);
    }
    return 1;
}

static inline double sub_current(const SubWork *w) {
    return sub_fitness(w, w->total, w->fixed >= 0 ? w->fixed : sub_entropy_factor(w));
}

/* Trial: give symbol sym[j] the letter let[j] (j < k) in w->plain. Returns the
 * trial fitness; sub_commit keeps it, sub_revert restores the letters. */
static double sub_try(SubWork *w, const int *sym, const uint8_t *let, int k) {
    const SubCipher *c = w->c;
    int32_t size = c->size, last = w->nwin - 1;
    w->tick++;
    w->nw = 0;
    w->nchanged = 0;
    for (int j = 0; j < k; j++) {
        int s = sym[j];
        uint8_t letter = let[j];
        for (int32_t q = w->occ_start[s]; q < w->occ_start[s + 1]; q++) {
            int32_t i = w->occ[q];
            uint8_t old = w->plain[i];
            if (old == letter) continue;
            w->changed[w->nchanged] = i;
            w->saved[w->nchanged++] = old;
            w->counts[old]--;
            w->counts[letter]++;
            w->plain[i] = letter;
            int32_t lo = i - size + 1 < 0 ? 0 : i - size + 1, hi = i < last ? i : last;
            for (int32_t at = lo; at <= hi; at++)
                if (w->valid[at] && w->stamp[at] != w->tick) { w->stamp[at] = w->tick; w->wlist[w->nw++] = at; }
        }
    }
    int64_t delta = 0;
    for (int32_t j = 0; j < w->nw; j++) {
        int32_t at = w->wlist[j];
        w->wnew[j] = (uint8_t)sub_window(w, at);
        delta += (int64_t)w->wnew[j] - w->win[at];
    }
    w->trial_total = w->total + delta;
    return sub_fitness(w, w->trial_total, w->fixed >= 0 ? w->fixed : sub_entropy_factor(w));
}

static void sub_commit(SubWork *w) {
    w->total = w->trial_total;
    for (int32_t j = 0; j < w->nw; j++) w->win[w->wlist[j]] = w->wnew[j];
}

static void sub_revert(SubWork *w) {
    for (int32_t j = 0; j < w->nchanged; j++) {
        int32_t i = w->changed[j];
        w->counts[w->plain[i]]--;
        w->counts[w->saved[j]]++;
        w->plain[i] = w->saved[j];
    }
}

/* A random move on `key`: the symbols whose letters change (sym), their new
 * letters (let) and, for one-to-one keys, the swapped slots (a, b). Returns
 * the number of symbols to rescore (0 = no change). */
static int sub_move(const SubWork *w, const uint8_t *key, Rng *r, int *sym, uint8_t *let, int *a, int *b) {
    const SubCipher *c = w->c;
    if (w->npresent == 0) return 0;
    *a = w->present[rng_below(r, w->npresent)];
    if (!c->homophonic) {
        *b = rng_below(r, 25);
        if (*b >= *a) (*b)++;
        int k = 0;
        sym[k] = *a; let[k++] = key[*b];
        if (*b < c->nsym && w->is_present[*b]) { sym[k] = *b; let[k++] = key[*a]; }
        return k;
    }
    if (w->npresent >= 2 && rng_double(r) < 0.2) {
        *b = w->present[rng_below(r, w->npresent - 1)];
        if (*b == *a) *b = w->present[w->npresent - 1];
        if (key[*a] == key[*b]) return 0;
        sym[0] = *a; let[0] = key[*b];
        sym[1] = *b; let[1] = key[*a];
        return 2;
    }
    *b = -1;
    int letter = rng_below(r, 25);
    if (letter >= key[*a]) letter++;
    sym[0] = *a; let[0] = (uint8_t)letter;
    return 1;
}

static void sub_apply(const SubCipher *c, uint8_t *key, int a, int b, const uint8_t *let, int k) {
    if (!c->homophonic) { uint8_t t = key[a]; key[a] = key[b]; key[b] = t; return; }
    if (b >= 0) { uint8_t t = key[a]; key[a] = key[b]; key[b] = t; return; }
    (void)k;
    key[a] = let[0];
}

/* Reset the state for a run of `iterations` moves cooling from t_start to
 * t_end. The caller fills state->key with the starting key afterwards (a
 * permutation of 0..25 in slots 0..25 for one-to-one keys). */
EXPORT void cct_sub_init(SubState *st, uint64_t seed, int64_t iterations, double t_start, double t_end) {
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
 * over), or -1 when out of memory or the input is invalid. */
EXPORT int64_t cct_sub_anneal(const SubCipher *c, int64_t max_steps, SubState *st) {
    SubWork w;
    if (!sub_work_init(&w, c, st->key)) { sub_work_free(&w); return -1; }
    Rng r;
    memcpy(r.s, st->rng, sizeof r.s);
    double start = sub_current(&w);
    if (!st->started) {
        st->current_score = st->best_score = start;
        memcpy(st->best, st->key, sizeof st->best);
        st->started = 1;
    }
    st->current_score = start;
    int sym[2], a, b;
    uint8_t let[2];
    int64_t done = 0;
    while (done < max_steps && st->step < st->iterations) {
        int k = sub_move(&w, st->key, &r, sym, let, &a, &b);
        if (k) {
            double score = sub_try(&w, sym, let, k);
            if (cct_accept(&r, score - st->current_score, st->temp)) {
                sub_commit(&w);
                sub_apply(c, st->key, a, b, let, k);
                st->current_score = score;
                if (score > st->best_score) { st->best_score = score; memcpy(st->best, st->key, sizeof st->best); }
            } else {
                sub_revert(&w);
            }
        }
        st->temp *= st->ratio;
        st->step++;
        done++;
    }
    memcpy(st->rng, r.s, sizeof r.s);
    sub_work_free(&w);
    return done;
}

/* Hill-climb polish of state->best: every single move (one-to-one: swap the
 * letters of a symbol that occurs with any other slot; homophonic: give a
 * symbol that occurs any other letter), keeping a move only if it raises the
 * fitness by more than 1e-12, for up to max_rounds passes. Returns the final
 * fitness (also stored in best_score), or -9999 when out of memory. */
EXPORT double cct_sub_polish(const SubCipher *c, int32_t max_rounds, SubState *st) {
    SubWork w;
    if (!sub_work_init(&w, c, st->best)) { sub_work_free(&w); return -9999.0; }
    double score = sub_current(&w);
    int sym[2];
    uint8_t let[2];
    for (int32_t round = 0; round < max_rounds; round++) {
        int improved = 0;
        for (int p = 0; p < w.npresent; p++) {
            int a = w.present[p];
            if (!c->homophonic) {
                for (int b = 0; b < 26; b++) {
                    if (b == a) continue;
                    int k = 0;
                    sym[k] = a; let[k++] = st->best[b];
                    if (b < c->nsym && w.is_present[b]) { sym[k] = b; let[k++] = st->best[a]; }
                    double s = sub_try(&w, sym, let, k);
                    if (s > score + 1e-12) {
                        sub_commit(&w);
                        uint8_t t = st->best[a]; st->best[a] = st->best[b]; st->best[b] = t;
                        score = s; improved = 1;
                    } else sub_revert(&w);
                }
            } else {
                for (int letter = 0; letter < 26; letter++) {
                    if (letter == st->best[a]) continue;
                    sym[0] = a; let[0] = (uint8_t)letter;
                    double s = sub_try(&w, sym, let, 1);
                    if (s > score + 1e-12) { sub_commit(&w); st->best[a] = (uint8_t)letter; score = s; improved = 1; }
                    else sub_revert(&w);
                }
            }
        }
        if (!improved) break;
    }
    sub_work_free(&w);
    /* recomputed from scratch (equal to the running value) */
    if (!sub_work_init(&w, c, st->best)) { sub_work_free(&w); return -9999.0; }
    score = sub_current(&w);
    sub_work_free(&w);
    st->best_score = score;
    return score;
}

/* One-shot: fitness of `key`; the plaintext letters go to `out` when it is not
 * NULL. Returns -9999 when the input is invalid or memory runs out. */
EXPORT double cct_sub_score(const SubCipher *c, const uint8_t *key, uint8_t *out) {
    SubWork w;
    if (!sub_work_init(&w, c, key)) { sub_work_free(&w); return -9999.0; }
    double score = sub_current(&w);
    if (out) memcpy(out, w.plain, (size_t)c->n);
    sub_work_free(&w);
    return score;
}
