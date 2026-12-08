/* Gromark engines: gromark_solver.py */
#pragma STDC FP_CONTRACT OFF   /* bit-exact annealing.Fitness: no fused multiply-add */
#include "cct_common.h"

#define GROMARK_MAX_BASE 32

/* Input guards (the Python wrappers raise ValueError first): cipher codes must
 * be 0-25, the base 2-32 (histogram width) and the primer at least 2 digits
 * (chain addition reads d[i-L+1]). Bad input returns early instead of
 * indexing outside the histograms. */
static int gm_codes_ok(const uint8_t *cipher, int32_t n) {
    if (n < 0) return 0;
    for (int i = 0; i < n; i++) if (cipher[i] > 25) return 0;
    return 1;
}
static int gm_params_ok(int32_t base, int32_t plen) {
    return base >= 2 && base <= GROMARK_MAX_BASE && plen >= 2;
}

/* Keystream of primer number `value` (plen digits in base `base`, most
 * significant first), extended by chain addition d[i] = (d[i-L] + d[i-L+1]) mod base. */
static void gromark_digits(int64_t value, int32_t n, int32_t base, int32_t plen, int32_t *digits) {
    for (int i = plen - 1; i >= 0; i--) { digits[i < n ? i : 0] = (int32_t)(value % base); value /= base; }
    for (int i = plen; i < n; i++) digits[i] = (digits[i - plen] + digits[i - plen + 1]) % base;
}

/* Window score of one keystream: sum over cipher letters of max over s of
 * sum log P_english(s - sign*d). */
static double gromark_score(const uint8_t *cipher, int32_t n, int32_t base, int32_t sign, const double *logp,
                            const int32_t *digits) {
    int32_t hist[26][GROMARK_MAX_BASE];
    memset(hist, 0, sizeof(hist));
    for (int i = 0; i < n; i++) hist[cipher[i]][digits[i]]++;
    double score = 0.0;
    for (int c = 0; c < 26; c++) {
        double best = -1e300;
        int any = 0;
        for (int d = 0; d < base; d++) if (hist[c][d]) { any = 1; break; }
        if (!any) continue;
        for (int s = 0; s < 26; s++) {
            double v = 0.0;
            for (int d = 0; d < base; d++) {
                if (!hist[c][d]) continue;
                int p = (s - sign * d) % 26; if (p < 0) p += 26;
                v += hist[c][d] * logp[p];
            }
            if (v > best) best = v;
        }
        score += best;
    }
    return score;
}

/* Gromark primer screen (straight plaintext alphabet, unknown mixed cipher
 * alphabet). c = CA[(p + sign*d) mod 26], so p = s(c) - sign*d with s unknown per
 * cipher letter: for the right primer, the plaintext letters under one cipher
 * letter lie in a window of `base` consecutive letters. Higher = better.
 * Primers first..first+count-1 in base `base`, `plen` digits; base <= 32. */
EXPORT void cct_gromark_scores(const uint8_t *cipher, int32_t n, int32_t base, int32_t plen, int32_t sign,
                               const double *logp, int64_t first, int64_t count, double *out) {
    if (!gm_params_ok(base, plen) || !gm_codes_ok(cipher, n)) {
        for (int64_t q = 0; q < count; q++) out[q] = -INFINITY;
        return;
    }
    int32_t *digits = (int32_t *)malloc(sizeof(int32_t) * (size_t)(n > plen ? n : plen));
    for (int64_t q = 0; q < count; q++) {
        gromark_digits(first + q, n, base, plen, digits);
        out[q] = gromark_score(cipher, n, base, sign, logp, digits);
    }
    free(digits);
}

/* Top-K of (score, primer) pairs, compared as Python tuples: a min-heap whose
 * root is the smallest kept pair. */
static inline int gromark_less(double sa, int64_t pa, double sb, int64_t pb) {
    return sa < sb || (sa == sb && pa < pb);
}
static void gromark_sift_down(double *hs, int64_t *hp, int32_t size, int32_t i) {
    for (;;) {
        int32_t l = 2 * i + 1, r = l + 1, m = i;
        if (l < size && gromark_less(hs[l], hp[l], hs[m], hp[m])) m = l;
        if (r < size && gromark_less(hs[r], hp[r], hs[m], hp[m])) m = r;
        if (m == i) return;
        double ts = hs[i]; hs[i] = hs[m]; hs[m] = ts;
        int64_t tp = hp[i]; hp[i] = hp[m]; hp[m] = tp;
        i = m;
    }
}
static void gromark_sift_up(double *hs, int64_t *hp, int32_t i) {
    while (i > 0) {
        int32_t parent = (i - 1) / 2;
        if (!gromark_less(hs[i], hp[i], hs[parent], hp[parent])) return;
        double ts = hs[i]; hs[i] = hs[parent]; hs[parent] = ts;
        int64_t tp = hp[i]; hp[i] = hp[parent]; hp[parent] = tp;
        i = parent;
    }
}

/* Screen primers first..first+count-1 and keep the `keep` largest (score,
 * primer) pairs in a heap that persists between calls (heap_scores,
 * heap_primers, *heap_size), so Python can run the screen in chunks (progress
 * output, Ctrl+C). The kept set equals heapq.nlargest(keep, ...) over
 * (score, primer) tuples. */
EXPORT void cct_gromark_screen_top(const uint8_t *cipher, int32_t n, int32_t base, int32_t plen, int32_t sign,
                                   const double *logp, int64_t first, int64_t count, int32_t keep,
                                   double *heap_scores, int64_t *heap_primers, int32_t *heap_size) {
    if (!gm_params_ok(base, plen) || !gm_codes_ok(cipher, n)) return;
    int32_t *digits = (int32_t *)malloc(sizeof(int32_t) * (size_t)(n > plen ? n : plen));
    int32_t size = *heap_size;
    for (int64_t q = 0; q < count; q++) {
        int64_t primer = first + q;
        gromark_digits(primer, n, base, plen, digits);
        double score = gromark_score(cipher, n, base, sign, logp, digits);
        if (size < keep) {
            heap_scores[size] = score; heap_primers[size] = primer;
            gromark_sift_up(heap_scores, heap_primers, size);
            size++;
        } else if (keep > 0 && gromark_less(heap_scores[0], heap_primers[0], score, primer)) {
            heap_scores[0] = score; heap_primers[0] = primer;
            gromark_sift_down(heap_scores, heap_primers, size, 0);
        }
    }
    *heap_size = size;
    free(digits);
}

/* Python's sum() over floats (CPython 3.12+): the first term is added
 * plainly to the int 0, the rest with Neumaier compensation. */
typedef struct { double f, c; int started; } GmSum;
static inline void gm_sum_add(GmSum *s, double x) {
    if (!s->started) { s->f = x; s->started = 1; return; }
    double t = s->f + x;
    if (fabs(s->f) >= fabs(x)) s->c += (s->f - t) + x; else s->c += (x - t) + s->f;
    s->f = t;
}
static inline double gm_sum_value(const GmSum *s) {
    if (!s->started) return 0.0;
    return (s->c != 0.0 && isfinite(s->c)) ? s->f + s->c : s->f;
}

typedef struct { double value; int c, s; } GmOption;
static int gm_option_desc(const void *x, const void *y) {
    const GmOption *a = (const GmOption *)x, *b = (const GmOption *)y;
    if (a->value != b->value) return a->value < b->value ? 1 : -1;
    if (a->c != b->c) return a->c < b->c ? 1 : -1;
    return a->s < b->s ? 1 : (a->s > b->s ? -1 : 0);
}

/* gromark_solver.initial_s: a one-to-one assignment cipher letter -> s (its
 * position in the cipher alphabet) from the per-letter window fit: every
 * (value, c, s) sorted descending as Python tuples, then taken greedily. */
static void gromark_initial(const uint8_t *cipher, int32_t n, const int32_t *digits, int32_t base, int32_t sign,
                            const double *logp, uint8_t *s_out) {
    int32_t hist[26][GROMARK_MAX_BASE];
    memset(hist, 0, sizeof(hist));
    for (int i = 0; i < n; i++) hist[cipher[i]][digits[i]]++;
    GmOption options[26 * 26];
    int k = 0;
    for (int c = 0; c < 26; c++) {
        int any = 0;
        for (int d = 0; d < base; d++) if (hist[c][d]) { any = 1; break; }
        for (int s = 0; s < 26; s++) {
            double value = -1e9;
            if (any) {
                GmSum sum = {0.0, 0.0, 0};
                for (int d = 0; d < base; d++) {
                    if (!hist[c][d]) continue;
                    int p = (s - sign * d) % 26; if (p < 0) p += 26;
                    gm_sum_add(&sum, hist[c][d] * logp[p]);
                }
                value = gm_sum_value(&sum);
            }
            options[k].value = value; options[k].c = c; options[k].s = s; k++;
        }
    }
    qsort(options, 26 * 26, sizeof(GmOption), gm_option_desc);
    int assigned[26], used[26];
    for (int i = 0; i < 26; i++) { assigned[i] = 0; used[i] = 0; }
    for (int i = 0; i < 26 * 26; i++) {
        int c = options[i].c, s = options[i].s;
        if (!assigned[c] && !used[s]) { s_out[c] = (uint8_t)s; assigned[c] = 1; used[s] = 1; }
    }
}

static inline uint8_t gm_plain(int s, int sign, int d) {
    int p = (s - sign * d) % 26;
    return (uint8_t)(p < 0 ? p + 26 : p);
}

/* Scratch memory of gromark_refine for a text of n letters and n-gram size `size`. */
typedef struct {
    int32_t *positions, *start, *stamp, *windows, *wscore, *wnew, *saved;
    double *term;                                     /* term[k] = (k/n) log2(k/n) */
    void *block;
} GmWork;

static int gromark_work(GmWork *w, int32_t n, int32_t size) {
    size_t m = (size_t)(n > 0 ? n : 1), ws = m * (size_t)(size > 0 ? size : 1);
    size_t ints = m + 27 + m + ws + m + ws + m;
    w->block = malloc(sizeof(double) * (m + 1) + sizeof(int32_t) * ints);
    if (!w->block) return 0;
    w->term = (double *)w->block;
    w->positions = (int32_t *)(w->term + m + 1);
    w->start = w->positions + m;
    w->stamp = w->start + 27;
    w->windows = w->stamp + m;
    w->wscore = w->windows + ws;
    w->wnew = w->wscore + m;
    w->saved = w->wnew + ws;
    return 1;
}

/* letter_entropy(codes) ** weight from letter counts: the same terms, in the
 * same order, as annealing.letter_entropy (and cct_entropy_factor). */
static inline double gm_entropy_factor(const int *counts, const double *term, double weight) {
    double entropy = 0.0;
    for (int c = 0; c < 26; c++) if (counts[c]) entropy -= term[counts[c]];
    return pow(entropy, weight);
}

static inline int32_t gm_window(const uint8_t *plain, int w, const uint8_t *scores, int size) {
    int64_t index = 0;
    for (int t = 0; t < size; t++) index = index * 26 + plain[w + t];
    return scores[index];
}

/* One alphabet search at a fixed keystream: the text, its decryption under s
 * and the running fitness. Fitness = annealing.Fitness (fixed_factor < 0:
 * entropy recomputed), kept exactly by updating the n-gram total (per-window
 * scores cached) and the letter counts for the changed positions only. */
typedef struct {
    const uint8_t *cipher, *scores;
    const int32_t *digits;
    int32_t n, sign, size, count, tick, nw;
    double weight, fixed_factor, score;
    int64_t total, trial_total;
    uint8_t *s, *plain;
    GmWork *wk;
    int counts[26];
} GmSearch;

/* Decrypt under s and score it. Returns 0 when the text is shorter than one n-gram. */
static int gm_search_start(GmSearch *g, const uint8_t *cipher, int32_t n, const int32_t *digits, int32_t sign,
                           uint8_t *s, const uint8_t *scores, int32_t size, double weight, double fixed_factor,
                           uint8_t *plain, GmWork *wk) {
    g->cipher = cipher; g->n = n; g->digits = digits; g->sign = sign; g->s = s; g->scores = scores;
    g->size = size; g->weight = weight; g->fixed_factor = fixed_factor; g->plain = plain; g->wk = wk;
    for (int i = 0; i < n; i++) plain[i] = gm_plain(s[cipher[i]], sign, digits[i]);
    g->count = n - size + 1;
    if (g->count <= 0) return 0;
    int32_t *positions = wk->positions, *start = wk->start;
    int32_t fill[26];
    for (int c = 0; c < 26; c++) g->counts[c] = 0;
    for (int k = 1; k <= n; k++) { double p = (double)k / n; wk->term[k] = p * log2(p); }
    for (int c = 0; c <= 26; c++) start[c] = 0;
    for (int i = 0; i < n; i++) start[cipher[i] + 1]++;
    for (int c = 0; c < 26; c++) start[c + 1] += start[c];
    for (int c = 0; c < 26; c++) fill[c] = start[c];
    for (int i = 0; i < n; i++) positions[fill[cipher[i]]++] = i;
    for (int i = 0; i < n; i++) g->counts[plain[i]]++;
    g->total = 0;
    for (int w = 0; w < g->count; w++) {
        wk->stamp[w] = 0;
        wk->wscore[w] = gm_window(plain, w, scores, size);
        g->total += wk->wscore[w];
    }
    double factor = fixed_factor >= 0 ? fixed_factor : gm_entropy_factor(g->counts, wk->term, weight);
    g->score = (double)g->total / g->count * factor;
    g->tick = 0;
    return 1;
}

static inline int gm_present(const GmSearch *g, int letter) {
    return g->wk->start[letter] != g->wk->start[letter + 1];
}

/* Swap the positions of letters a and b, decrypt the changed letters and
 * return the fitness after the swap; follow with gm_keep or gm_undo. */
static double gm_try(GmSearch *g, int a, int b) {
    GmWork *wk = g->wk;
    int32_t *positions = wk->positions, *start = wk->start, *stamp = wk->stamp, *windows = wk->windows;
    uint8_t sa = g->s[a];
    g->s[a] = g->s[b]; g->s[b] = sa;
    int nw = 0, nc = 0;
    g->tick++;
    for (int pass = 0; pass < 2; pass++) {
        int letter = pass ? b : a;
        for (int q = start[letter]; q < start[letter + 1]; q++) {
            int i = positions[q];
            int lo = i - g->size + 1 < 0 ? 0 : i - g->size + 1, hi = i < g->count - 1 ? i : g->count - 1;
            for (int w = lo; w <= hi; w++) if (stamp[w] != g->tick) { stamp[w] = g->tick; windows[nw++] = w; }
            wk->saved[nc++] = g->plain[i];
            g->counts[g->plain[i]]--;
            g->plain[i] = gm_plain(g->s[letter], g->sign, g->digits[i]);
            g->counts[g->plain[i]]++;
        }
    }
    int64_t delta = 0;
    for (int k = 0; k < nw; k++) {
        wk->wnew[k] = gm_window(g->plain, windows[k], g->scores, g->size);
        delta += wk->wnew[k] - wk->wscore[windows[k]];
    }
    g->nw = nw;
    g->trial_total = g->total + delta;
    double factor = g->fixed_factor >= 0 ? g->fixed_factor : gm_entropy_factor(g->counts, wk->term, g->weight);
    return (double)g->trial_total / g->count * factor;
}

static void gm_keep(GmSearch *g, double trial) {
    g->score = trial;
    g->total = g->trial_total;
    for (int k = 0; k < g->nw; k++) g->wk->wscore[g->wk->windows[k]] = g->wk->wnew[k];
}

static void gm_undo(GmSearch *g, int a, int b) {
    GmWork *wk = g->wk;
    uint8_t sa = g->s[a];
    g->s[a] = g->s[b]; g->s[b] = sa;
    int nc = 0;
    for (int pass = 0; pass < 2; pass++) {
        int letter = pass ? b : a;
        for (int q = wk->start[letter]; q < wk->start[letter + 1]; q++) {
            int i = wk->positions[q];
            g->counts[g->plain[i]]--;
            g->plain[i] = (uint8_t)wk->saved[nc++];
            g->counts[g->plain[i]]++;
        }
    }
}

/* gromark_solver.refine: hill-climb the cipher alphabet by swapping the
 * positions of two letters (a present in the ciphertext, b any other); keep a
 * swap when the fitness rises by more than 1e-9; at most `rounds` rounds.
 * s: 26 positions (a permutation of 0..25), updated in place; plain: n codes.
 * Returns the fitness. */
static double gromark_refine(const uint8_t *cipher, int32_t n, const int32_t *digits, int32_t sign, uint8_t *s,
                             const uint8_t *scores, int32_t size, double weight, double fixed_factor, int32_t rounds,
                             uint8_t *plain, GmWork *wk) {
    GmSearch g;
    if (!gm_search_start(&g, cipher, n, digits, sign, s, scores, size, weight, fixed_factor, plain, wk))
        return -9999.0;
    for (int round = 0; round < rounds; round++) {
        int improved = 0;
        for (int a = 0; a < 26; a++) {
            if (!gm_present(&g, a)) continue;
            for (int b = 0; b < 26; b++) {
                if (b == a) continue;
                double trial = gm_try(&g, a, b);
                if (trial > g.score + 1e-9) { gm_keep(&g, trial); improved = 1; }
                else gm_undo(&g, a, b);
            }
        }
        if (!improved) break;
    }
    return g.score;
}

/* Simulated annealing of the cipher alphabet at one keystream: `iterations`
 * random swaps (a letter present in the ciphertext with any other letter),
 * accepted when the fitness does not fall or with probability exp(diff / T),
 * T cooling geometrically from t_start to t_end; then a refine climb from the
 * best alphabet seen. Hill-climbing alone stalls on short texts: at the true
 * primer of the 78-letter CryptoCrack example 1 random restart in 200 reached
 * the key. s: the starting alphabet, replaced by the result. Returns the fitness. */
static double gromark_anneal(const uint8_t *cipher, int32_t n, const int32_t *digits, int32_t sign, uint8_t *s,
                             const uint8_t *scores, int32_t size, double weight, double fixed_factor,
                             int64_t iterations, double t_start, double t_end, int32_t rounds, Rng *r,
                             uint8_t *plain, GmWork *wk) {
    GmSearch g;
    if (!gm_search_start(&g, cipher, n, digits, sign, s, scores, size, weight, fixed_factor, plain, wk))
        return -9999.0;
    int present[26], np = 0;
    for (int c = 0; c < 26; c++) if (gm_present(&g, c)) present[np++] = c;
    uint8_t best[26];
    memcpy(best, s, 26);
    double best_score = g.score, temperature = t_start, ratio = cct_cooling_ratio(t_start, t_end, iterations);
    if (np > 0) {
        for (int64_t it = 0; it < iterations; it++, temperature *= ratio) {
            int a = present[rng_below(r, np)], b = rng_below(r, 25);
            if (b >= a) b++;
            double trial = gm_try(&g, a, b);
            if (cct_accept(r, trial - g.score, temperature)) {
                gm_keep(&g, trial);
                if (g.score > best_score) { best_score = g.score; memcpy(best, s, 26); }
            } else {
                gm_undo(&g, a, b);
            }
        }
    }
    memcpy(s, best, 26);
    return gromark_refine(cipher, n, digits, sign, s, scores, size, weight, fixed_factor, rounds, plain, wk);
}

/* gromark_solver.initial_s for one keystream (digits: n values 0..base-1,
 * base 2..32). Returns 0, or -1 (s_out untouched) on bad input. */
EXPORT int32_t cct_gromark_initial_s(const uint8_t *cipher, int32_t n, const int32_t *digits, int32_t base,
                                     int32_t sign, const double *logp, uint8_t *s_out) {
    if (base < 2 || base > GROMARK_MAX_BASE || !gm_codes_ok(cipher, n)) return -1;
    for (int i = 0; i < n; i++) if (digits[i] < 0 || digits[i] >= base) return -1;
    gromark_initial(cipher, n, digits, base, sign, logp, s_out);
    return 0;
}

/* gromark_solver.refine for one keystream; s_io updated in place. Returns the
 * fitness (-9999 when the text is shorter than one n-gram or memory runs out). */
EXPORT double cct_gromark_refine(const uint8_t *cipher, int32_t n, const int32_t *digits, int32_t sign,
                                 uint8_t *s_io, const uint8_t *scores, int32_t size, double weight,
                                 double fixed_factor, int32_t rounds, uint8_t *plain_out) {
    if (!gm_codes_ok(cipher, n)) return NAN;
    GmWork wk;
    if (!gromark_work(&wk, n, size)) return -9999.0;
    double score = gromark_refine(cipher, n, digits, sign, s_io, scores, size, weight, fixed_factor, rounds,
                                  plain_out, &wk);
    free(wk.block);
    return score;
}

/* Keystream + initial_s + refine for each of `m` primer numbers: writes 26
 * alphabet positions per primer (s_out, m x 26) and the fitness (fitness_out). */
EXPORT void cct_gromark_refine_primers(const uint8_t *cipher, int32_t n, int32_t base, int32_t plen, int32_t sign,
                                       const double *logp, const int64_t *primers, int32_t m,
                                       const uint8_t *scores, int32_t size, double weight, double fixed_factor,
                                       int32_t rounds, uint8_t *s_out, double *fitness_out) {
    if (!gm_params_ok(base, plen) || !gm_codes_ok(cipher, n)) {
        for (int32_t q = 0; q < m; q++) {
            for (int c = 0; c < 26; c++) s_out[(size_t)q * 26 + c] = (uint8_t)c;
            fitness_out[q] = NAN;
        }
        return;
    }
    int32_t *digits = (int32_t *)malloc(sizeof(int32_t) * (size_t)(n > plen ? n : plen));
    uint8_t *plain = (uint8_t *)malloc((size_t)(n > 0 ? n : 1));
    GmWork wk;
    int ok = digits && plain && gromark_work(&wk, n, size);
    for (int32_t q = 0; q < m; q++) {
        uint8_t *s = s_out + (size_t)q * 26;
        if (!ok) { for (int c = 0; c < 26; c++) s[c] = (uint8_t)c; fitness_out[q] = -9999.0; continue; }
        gromark_digits(primers[q], n, base, plen, digits);
        gromark_initial(cipher, n, digits, base, sign, logp, s);
        fitness_out[q] = gromark_refine(cipher, n, digits, sign, s, scores, size, weight, fixed_factor, rounds,
                                        plain, &wk);
    }
    if (ok) free(wk.block);
    free(plain);
    free(digits);
}

/* The complementary primer: every digit d -> (base - d) mod base. Chain
 * addition is linear mod base, so its whole keystream is the negated one. */
static int64_t gromark_complement(int64_t value, int32_t base, int32_t plen) {
    int64_t out = 0, scale = 1;
    for (int i = 0; i < plen; i++) {
        int64_t d = value % base;
        value /= base;
        out += ((base - d) % base) * scale;
        scale *= base;
    }
    return out;
}

/* Restart stage of gromark_solver.solve, for candidates whose first climb
 * (from initial_s) may have stalled. For candidate q (primer_io[q],
 * sign_io[q], alphabet s_io[26q..26q+25] from that climb):
 *  1. climb again from the given alphabet and from `restarts` random alphabets
 *     (generator seeded from seed, primer and sign, so a candidate's result
 *     does not depend on how the candidates are split into calls); keep the
 *     best;
 *  2. climb from the complementary key of that best: the other direction,
 *     primer digits -d mod base, alphabet positions s - sign*base mod 26. It
 *     decrypts every letter whose keystream digit is not 0, so a candidate that
 *     is the complement of the true key (88-93% of letters right) climbs from
 *     there to the true key, even when the true primer missed the screen.
 * The better of 1 and 2 is written back to primer_io, sign_io, s_io and
 * fitness_io (fitness -9999 and the inputs unchanged when memory runs out). */
EXPORT void cct_gromark_restarts(const uint8_t *cipher, int32_t n, int32_t base, int32_t plen, int64_t *primer_io,
                                 int32_t *sign_io, int32_t m, int32_t restarts, uint64_t seed,
                                 const uint8_t *scores, int32_t size, double weight, double fixed_factor,
                                 int32_t rounds, uint8_t *s_io, double *fitness_io) {
    if (!gm_params_ok(base, plen) || !gm_codes_ok(cipher, n)) {
        for (int32_t q = 0; q < m; q++) fitness_io[q] = NAN;
        return;
    }
    int32_t *digits = (int32_t *)malloc(sizeof(int32_t) * (size_t)(n > plen ? n : plen));
    uint8_t *plain = (uint8_t *)malloc((size_t)(n > 0 ? n : 1));
    GmWork wk;
    int ok = digits && plain && gromark_work(&wk, n, size);
    for (int32_t q = 0; q < m && ok; q++) {
        int64_t primer = primer_io[q];
        int32_t sign = sign_io[q] < 0 ? -1 : 1;
        uint8_t *s = s_io + (size_t)q * 26, best[26], trial[26];
        Rng r;
        rng_seed(&r, seed ^ ((uint64_t)primer * 0x9E3779B97F4A7C15ULL) ^ (sign > 0 ? 0x5bd1e995ULL : 0));
        gromark_digits(primer, n, base, plen, digits);
        memcpy(best, s, 26);
        double best_fit = gromark_refine(cipher, n, digits, sign, best, scores, size, weight, fixed_factor, rounds,
                                         plain, &wk);
        for (int32_t k = 0; k < restarts; k++) {
            for (int c = 0; c < 26; c++) trial[c] = (uint8_t)c;
            for (int c = 25; c > 0; c--) {                       /* Fisher-Yates */
                int j = rng_below(&r, c + 1);
                uint8_t t = trial[c]; trial[c] = trial[j]; trial[j] = t;
            }
            double fit = gromark_refine(cipher, n, digits, sign, trial, scores, size, weight, fixed_factor, rounds,
                                        plain, &wk);
            if (fit > best_fit) { best_fit = fit; memcpy(best, trial, 26); }
        }
        int64_t other = gromark_complement(primer, base, plen);
        gromark_digits(other, n, base, plen, digits);
        for (int c = 0; c < 26; c++) trial[c] = (uint8_t)((((best[c] - sign * base) % 26) + 26) % 26);
        double other_fit = gromark_refine(cipher, n, digits, -sign, trial, scores, size, weight, fixed_factor, rounds,
                                          plain, &wk);
        if (other_fit > best_fit) {
            primer_io[q] = other; sign_io[q] = -sign; memcpy(s, trial, 26); fitness_io[q] = other_fit;
        } else {
            memcpy(s, best, 26); fitness_io[q] = best_fit;
        }
    }
    if (!ok) for (int32_t q = 0; q < m; q++) fitness_io[q] = -9999.0;
    if (ok) free(wk.block);
    free(plain);
    free(digits);
}

/* Annealing stage of gromark_solver.solve, for short texts where the climbs
 * stall. Same candidates and outputs as cct_gromark_restarts, but each of the
 * `restarts` + 1 searches (from the given alphabet, then from random ones) is
 * gromark_anneal with `iterations` swaps cooling from t_start to t_end; then
 * the complementary key is climbed from the best, as there. The generator is
 * seeded from seed, primer and sign, so a candidate's result does not depend
 * on how the candidates are split into calls. */
EXPORT void cct_gromark_anneal(const uint8_t *cipher, int32_t n, int32_t base, int32_t plen, int64_t *primer_io,
                               int32_t *sign_io, int32_t m, int32_t restarts, int64_t iterations, double t_start,
                               double t_end, uint64_t seed, const uint8_t *scores, int32_t size, double weight,
                               double fixed_factor, int32_t rounds, uint8_t *s_io, double *fitness_io) {
    if (!gm_params_ok(base, plen) || !gm_codes_ok(cipher, n) || !(t_start > 0) || !(t_end > 0)) {
        for (int32_t q = 0; q < m; q++) fitness_io[q] = NAN;
        return;
    }
    int32_t *digits = (int32_t *)malloc(sizeof(int32_t) * (size_t)(n > plen ? n : plen));
    uint8_t *plain = (uint8_t *)malloc((size_t)(n > 0 ? n : 1));
    GmWork wk;
    int ok = digits && plain && gromark_work(&wk, n, size);
    for (int32_t q = 0; q < m && ok; q++) {
        int64_t primer = primer_io[q];
        int32_t sign = sign_io[q] < 0 ? -1 : 1;
        uint8_t *s = s_io + (size_t)q * 26, best[26], trial[26];
        Rng r;
        rng_seed(&r, seed ^ ((uint64_t)primer * 0x9E3779B97F4A7C15ULL) ^ (sign > 0 ? 0x5bd1e995ULL : 0));
        gromark_digits(primer, n, base, plen, digits);
        double best_fit = -INFINITY;
        for (int32_t k = 0; k <= restarts; k++) {
            if (k == 0) {
                memcpy(trial, s, 26);
            } else {
                for (int c = 0; c < 26; c++) trial[c] = (uint8_t)c;
                for (int c = 25; c > 0; c--) {                   /* Fisher-Yates */
                    int j = rng_below(&r, c + 1);
                    uint8_t t = trial[c]; trial[c] = trial[j]; trial[j] = t;
                }
            }
            double fit = gromark_anneal(cipher, n, digits, sign, trial, scores, size, weight, fixed_factor,
                                        iterations, t_start, t_end, rounds, &r, plain, &wk);
            if (fit > best_fit) { best_fit = fit; memcpy(best, trial, 26); }
        }
        int64_t other = gromark_complement(primer, base, plen);
        gromark_digits(other, n, base, plen, digits);
        for (int c = 0; c < 26; c++) trial[c] = (uint8_t)((((best[c] - sign * base) % 26) + 26) % 26);
        double other_fit = gromark_refine(cipher, n, digits, -sign, trial, scores, size, weight, fixed_factor, rounds,
                                          plain, &wk);
        if (other_fit > best_fit) {
            primer_io[q] = other; sign_io[q] = -sign; memcpy(s, trial, 26); fitness_io[q] = other_fit;
        } else {
            memcpy(s, best, 26); fitness_io[q] = best_fit;
        }
    }
    if (!ok) for (int32_t q = 0; q < m; q++) fitness_io[q] = -9999.0;
    if (ok) free(wk.block);
    free(plain);
    free(digits);
}
