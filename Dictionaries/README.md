# Dictionaries

One word list per language, used by the dictionary attacks (Vigenère, Beaufort, Porta, Quagmire, Autokey, Playfair, Keyed Columnar, Routes & Irregular, Modular Add / Subtract, XOR) and the Word Pattern Attack. The toolkit reads the list of the session language (menu key `L`); a language without a list falls back to English.

| File | Source |
|---|---|
| `english.txt` | The toolkit's English list (formerly `scripts/data/words_alpha.txt`), one word per line, alphabetical. |
| the other 17 `<language>.txt` | Leipzig Corpora Collection word lists (below), most frequent word first. |

## Leipzig Corpora Collection lists

Built with `build_word_lists.py` from the word list (`*-words.txt`) of one 100,000-sentence news corpus per language, downloaded from `https://downloads.wortschatz-leipzig.de/corpora/<corpus>.tar.gz`:

| Language | Corpus | Words |
|---|---|---|
| croatian | hrv_news_2020_100K | 45,281 |
| czech | ces_news_2023_100K | 44,746 |
| danish | dan_news_2022_100K | 28,187 |
| dutch | nld_news_2023_100K | 26,019 |
| finnish | fin_news_2022_100K | 42,833 |
| french | fra_news_2023_100K | 28,028 |
| german | deu_news_2023_100K | 32,853 |
| hungarian | hun_news_2023_100K | 48,434 |
| indonesian | ind_news_2023_100K | 24,729 |
| italian | ita_news_2023_100K | 31,764 |
| polish | pol_news_2023_100K | 41,669 |
| portuguese | por_news_2023_100K | 29,220 |
| romanian | ron_news_2022_100K | 33,409 |
| slovak | slk_news_2020_100K | 41,936 |
| slovenian | slv_news_2020_100K | 44,773 |
| spanish | spa_news_2023_100K | 32,850 |
| swedish | swe_news_2023_100K | 30,354 |

Each word is lower-cased and its accents folded (é -> e, ß -> ss, œ -> oe, ł -> l, ...), so that it matches the letters A-Z the solvers use; words with other characters are dropped, and words seen fewer than 3 times in the corpus (typos, rare names) are left out.

**Licence and citation.** The Leipzig Corpora Collection's terms of usage make the downloadable corpora available under Creative Commons CC BY (https://wortschatz.uni-leipzig.de/en/usage). These lists are derived from them, used in a non-commercial project, and cite:

> D. Goldhahn, T. Eckart and U. Quasthoff: Building Large Monolingual Dictionaries at the Leipzig Corpora Collection: From 100 to 200 Languages. In: Proceedings of the 8th International Language Resources and Evaluation (LREC'12), 2012.

Leipzig Corpora Collection, https://wortschatz.uni-leipzig.de.
