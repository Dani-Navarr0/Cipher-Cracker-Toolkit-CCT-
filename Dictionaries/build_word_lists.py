"""Builds Dictionaries/<language>.txt from Leipzig Corpora Collection word
lists (the *-words.txt file of a corpus download: id, word, count).

Each word is lower-cased and its accents folded (NFKD without combining
marks; ß ss, œ oe, æ ae, ø o, ł l, đ d, ı i, þ th, ð d); words that are not
then made only of a-z are dropped, counts of words that fold to the same
spelling are added, words seen fewer than MIN_COUNT times are dropped (typos,
rare names), and the rest are written one per line, most frequent first.

python Dictionaries/build_word_lists.py <folder with *-words.txt files>
The corpus used for each language is in Dictionaries/README.md."""
import os
import sys
import unicodedata

MIN_COUNT = 3
CORPORA = {
    "croatian": "hrv_news_2020_100K", "czech": "ces_news_2023_100K", "danish": "dan_news_2022_100K",
    "dutch": "nld_news_2023_100K", "finnish": "fin_news_2022_100K", "french": "fra_news_2023_100K",
    "german": "deu_news_2023_100K", "hungarian": "hun_news_2023_100K", "indonesian": "ind_news_2023_100K",
    "italian": "ita_news_2023_100K", "polish": "pol_news_2023_100K", "portuguese": "por_news_2023_100K",
    "romanian": "ron_news_2022_100K", "slovak": "slk_news_2020_100K", "slovenian": "slv_news_2020_100K",
    "spanish": "spa_news_2023_100K", "swedish": "swe_news_2023_100K",
}
_SPECIAL = str.maketrans({"ß": "ss", "œ": "oe", "æ": "ae", "ø": "o", "ł": "l", "đ": "d", "ı": "i", "þ": "th",
                          "ð": "d"})


def fold(word):
    if not word.isalpha():         # digits, apostrophes, signs such as ™ (which NFKD would turn into TM)
        return None
    word = word.lower().translate(_SPECIAL)
    word = "".join(ch for ch in unicodedata.normalize("NFKD", word) if not unicodedata.combining(ch))
    return word if word.isascii() and word.isalpha() else None


def build(source, target):
    counts = {}
    with open(source, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 3 or not parts[2].isdigit():
                continue
            word = fold(parts[1])
            if word:
                counts[word] = counts.get(word, 0) + int(parts[2])
    words = sorted((w for w, n in counts.items() if n >= MIN_COUNT), key=lambda w: (-counts[w], w))
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(words) + "\n")
    return len(words)


if __name__ == "__main__":
    folder = sys.argv[1]
    here = os.path.dirname(os.path.abspath(__file__))
    for language, corpus in CORPORA.items():
        n = build(os.path.join(folder, corpus + "-words.txt"), os.path.join(here, language + ".txt"))
        print(f"{language}: {n:,} words from {corpus}")
