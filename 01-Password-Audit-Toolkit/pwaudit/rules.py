"""A small word mangling rule engine.

This copies the idea of hashcat and John the Ripper rules, but only a handful
of the common functions. Each rule is a short string of commands applied to a
word in order. I use it to turn a small wordlist into many candidates, which is
how real password cracking actually finds "Password1" from "password".

Supported commands:
  :        do nothing (try the word as it is)
  l        lowercase the whole word
  u        uppercase the whole word
  c        capitalize (first letter upper, rest lower)
  r        reverse the word
  d        duplicate the word (test -> testtest)
  $X       append the character X
  ^X       prepend the character X
"""


def apply_rule(word: str, rule: str) -> str:
    out = word
    i = 0
    while i < len(rule):
        cmd = rule[i]
        if cmd == ":":
            pass
        elif cmd == "l":
            out = out.lower()
        elif cmd == "u":
            out = out.upper()
        elif cmd == "c":
            out = out.capitalize()
        elif cmd == "r":
            out = out[::-1]
        elif cmd == "d":
            out = out + out
        elif cmd == "$":
            i += 1
            if i < len(rule):
                out = out + rule[i]
        elif cmd == "^":
            i += 1
            if i < len(rule):
                out = rule[i] + out
        # unknown commands are ignored on purpose, same as JtR
        i += 1
    return out


def candidates(word: str, rules):
    """Yield every unique candidate for a word under a list of rules."""
    seen = set()
    for rule in rules:
        cand = apply_rule(word, rule)
        if cand not in seen:
            seen.add(cand)
            yield cand


def load_rules(path):
    rules = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            rules.append(line)
    return rules
