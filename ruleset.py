"""
The ruleset: reads the TOML rules and matches them with Tyran.

Tyran (https://github.com/mabel-dev/tyran) is Opteryx's regex engine: RE2
syntax, matched over bytes in linear time, so no rule can be made to hang by
the file it is scanning. It matches one pattern at a time and knows nothing of
rules; this module is what turns patterns into rules. The format is described
at the top of rules/secrets.toml.
"""

import tomllib
from typing import Any
from typing import Dict
from typing import List
from typing import NamedTuple
from typing import Tuple

import tyran

RULE_FIELDS = {
    "description",
    "provider",
    "kind",
    "importance",
    "mask",
    "author",
    "version",
    "timestamp",
    "patterns",
    "exclusions",
}


class RulesError(ValueError):
    """The rules cannot be used. The message says which rule, and why."""


class Pattern(NamedTuple):
    name: str
    regex: tyran.Regex
    unless: Tuple[tyran.Regex, ...]


class Rule(NamedTuple):
    name: str
    meta: Dict[str, str]
    patterns: Tuple[Pattern, ...]


class Match(NamedTuple):
    """One pattern's match. `start` and `end` are byte offsets."""

    rule: Rule
    pattern: str
    start: int
    end: int


def _spans(regex: tyran.Regex, data: bytes) -> List[Tuple[int, int]]:
    return [groups[0] for groups in regex.findall(data)]


def _compile(source: Any, where: str) -> tyran.Regex:
    if not isinstance(source, str):
        raise RulesError(f"{where}: expected a regular expression in quotes")
    try:
        regex = tyran.Regex(tyran.compile(source.encode("utf-8")))
    except ValueError as e:
        raise RulesError(f"{where}: {e}") from e
    if regex.is_match(b""):
        raise RulesError(f"{where}: matches the empty string, so it would match everywhere")
    return regex


class Ruleset:
    """Compiled rules. Not thread-safe, as a tyran.Regex is not."""

    def __init__(self, source: str):
        try:
            document = tomllib.loads(source)
        except tomllib.TOMLDecodeError as e:
            raise RulesError(f"not a TOML rules file: {e}") from e

        # Every pattern's source, for the combined regexes that find_spans uses
        self._sources: List[str] = []
        self.rules = tuple(self._rule(name, body) for name, body in document.items())
        if not self._sources:
            raise RulesError("there are no rules in it")
        self._combined = self._combine(self._sources)

    def _rule(self, name: str, body: Any) -> Rule:
        if not isinstance(body, dict):
            raise RulesError(f"{name}: expected a [{name}] table")
        unknown = set(body) - RULE_FIELDS
        if unknown:
            raise RulesError(f"{name}: unknown field {', '.join(sorted(unknown))}")
        declared = body.get("patterns")
        if not isinstance(declared, dict) or not declared:
            raise RulesError(f"{name}: has no [{name}.patterns]")
        excluded = body.get("exclusions", {})
        if not isinstance(excluded, dict):
            raise RulesError(f"{name}: exclusions must be a [{name}.exclusions] table")

        exclusions = {
            key: _compile(value, f"{name}.exclusions.{key}") for key, value in excluded.items()
        }
        used = set()
        patterns = []
        for key, value in declared.items():
            where = f"{name}.patterns.{key}"
            unless: List[str] = []
            if isinstance(value, dict):
                if set(value) != {"match", "unless"}:
                    raise RulesError(f"{where}: expected {{ match = ..., unless = [...] }}")
                value, unless = value["match"], value["unless"]
                if not isinstance(unless, list):
                    raise RulesError(f"{where}: unless must be a list of exclusions")
                for exclusion in unless:
                    if exclusion not in exclusions:
                        raise RulesError(f"{where}: no exclusion named {exclusion!r}")
            used.update(unless)
            patterns.append(
                Pattern(key, _compile(value, where), tuple(exclusions[e] for e in unless))
            )
            self._sources.append(value)
        if set(exclusions) - used:
            unused = ", ".join(sorted(set(exclusions) - used))
            raise RulesError(f"{name}: exclusion not used by any pattern: {unused}")

        meta = {k: str(v) for k, v in body.items() if k not in ("patterns", "exclusions")}
        return Rule(name, meta, tuple(patterns))

    @classmethod
    def _combine(cls, sources: List[str]) -> List[tyran.Regex]:
        """
        One alternation of every pattern, so a file is read once rather than
        once per pattern. Tyran refuses a program that is too large, so a big
        ruleset is halved until it fits.
        """
        try:
            joined = "|".join(f"(?:{source})" for source in sources)
            return [tyran.Regex(tyran.compile(joined.encode("utf-8")))]
        except ValueError:
            if len(sources) == 1:
                raise
            middle = len(sources) // 2
            return cls._combine(sources[:middle]) + cls._combine(sources[middle:])

    def find_spans(self, data: bytes) -> List[Tuple[int, int]]:
        """
        Where anything might be, without saying what: a cheap first look at a
        whole file. Exclusions are not applied and matches do not overlap, so
        a span means "look closer at every line this touches". A pattern whose
        match is hidden behind another's starts within that other's span.
        """
        return [span for regex in self._combined for span in _spans(regex, data)]

    def match(self, data: bytes) -> List[Match]:
        """Every match of every pattern that no exclusion rules out."""
        matches = []
        for rule in self.rules:
            for pattern in rule.patterns:
                spans = _spans(pattern.regex, data)
                if not spans:
                    continue
                # An exclusion counts only if it starts within the match it is
                # about, so a placeholder never hides the secret beside it.
                excluded = [s for regex in pattern.unless for s, _ in _spans(regex, data)]
                matches.extend(
                    Match(rule, pattern.name, start, end)
                    for start, end in spans
                    if not any(start <= position <= end for position in excluded)
                )
        return matches
