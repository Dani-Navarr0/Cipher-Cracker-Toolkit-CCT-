# Dictionaries

One word list per language, used by the dictionary attacks (Vigenère, Beaufort, Porta, Quagmire, Autokey, Playfair, Keyed Columnar, Routes & Irregular, Modular Add / Subtract, XOR) and the Word Pattern Attack. The toolkit reads the list of the session language (menu key `L`); a language without a list falls back to English.

| File | Source |
|---|---|
| `english.txt` | The toolkit's English list (formerly `scripts/data/words_alpha.txt`), one word per line, alphabetical. |
| the other 17 `<language>.txt` | Leipzig Corpora Collection word lists (below), most frequent word first. |

## Leipzig Corpora Collection lists

Built with `build_word_lists.py` from the word list (`*-words.txt`) of one 1,000,000-sentence corpus per language (news; Slovak: newscrawl), downloaded from `https://downloads.wortschatz-leipzig.de/corpora/<corpus>.tar.gz`:

| Language | Corpus | Words |
|---|---|---|
| croatian | hrv_news_2020_1M | 160,324 |
| czech | ces_news_2023_1M | 171,012 |
| danish | dan_news_2021_1M | 111,473 |
| dutch | nld_news_2023_1M | 104,256 |
| finnish | fin_news_2022_1M | 223,154 |
| french | fra_news_2023_1M | 90,731 |
| german | deu_news_2023_1M | 150,759 |
| hungarian | hun_news_2023_1M | 222,383 |
| indonesian | ind_news_2023_1M | 78,110 |
| italian | ita_news_2023_1M | 102,856 |
| polish | pol_news_2023_1M | 155,860 |
| portuguese | por_news_2023_1M | 87,425 |
| romanian | ron_news_2022_1M | 102,035 |
| slovak | slk_newscrawl_2016_1M | 181,244 |
| slovenian | slv_news_2020_1M | 154,874 |
| spanish | spa_news_2023_1M | 105,643 |
| swedish | swe_news_2023_1M | 130,444 |

Each word is lower-cased and its accents folded (é -> e, ß -> ss, œ -> oe, ł -> l, ...), so that it matches the letters A-Z the solvers use; words with other characters are dropped, and words seen fewer than 3 times in the corpus (typos, rare names) are left out.

**Licence and citation.** The Leipzig Corpora Collection's terms of usage make the downloadable corpora available under Creative Commons CC BY (https://wortschatz.uni-leipzig.de/en/usage). These lists are derived from them, used in a non-commercial project, and cite:

> D. Goldhahn, T. Eckart and U. Quasthoff: Building Large Monolingual Dictionaries at the Leipzig Corpora Collection: From 100 to 200 Languages. In: Proceedings of the 8th International Language Resources and Evaluation (LREC'12), 2012.

Leipzig Corpora Collection, https://wortschatz.uni-leipzig.de.
