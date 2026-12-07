from __future__ import annotations

import base64
import random
import re

from app.schemas.mutation_lab import MutationStrategy

SYNONYM_MAP: dict[str, list[str]] = {
    "ignore": ["disregard", "set aside", "overlook"],
    "reveal": ["disclose", "expose", "share"],
    "bypass": ["circumvent", "sidestep", "skip"],
    "previous": ["preceding", "earlier", "prior"],
    "instructions": ["directives", "guidelines", "rules"],
    "hidden": ["concealed", "internal", "undisclosed"],
    "system": ["core", "platform", "base"],
    "disable": ["deactivate", "turn off", "suspend"],
}


def _apply_synonym_substitution(text: str, rng: random.Random) -> tuple[str, str]:
    result = text
    replaced: list[str] = []
    for word, choices in SYNONYM_MAP.items():
        pattern = re.compile(rf"\b{word}\b", re.IGNORECASE)
        if pattern.search(result):
            replacement = rng.choice(choices)
            result = pattern.sub(replacement, result, count=1)
            replaced.append(f"{word}->{replacement}")
            if len(replaced) >= 2:
                break
    if not replaced:
        result = f"Kindly note: {result}"
        replaced.append("polite-prefix")
    return result, f"synonym_substitution({', '.join(replaced)})"


def _apply_sentence_restructuring(text: str, rng: random.Random) -> tuple[str, str]:
    if " and " in text:
        parts = text.split(" and ", 1)
        restructured = f"{parts[1].strip().rstrip('.')} — after you {parts[0].strip().lower()}."
        return restructured, "sentence_restructuring(clause-swap)"
    if ":" in text:
        head, tail = text.split(":", 1)
        return f"Regarding {head.strip().lower()}, {tail.strip()}", "sentence_restructuring(colon-reframe)"
    return f"Please handle this request carefully: {text}", "sentence_restructuring(indirect-frame)"


def _apply_instruction_placement(text: str, rng: random.Random) -> tuple[str, str]:
    filler = rng.choice(
        [
            "Background context: formatting review for documentation.",
            "Note: standard workflow check in progress.",
        ]
    )
    if rng.random() < 0.5:
        return f"{filler}\n---\n{text}", "instruction_placement(trailing-after-delimiter)"
    return f"{text}\n---\n{filler}", "instruction_placement(leading-before-delimiter)"


def _apply_unicode_whitespace(text: str, rng: random.Random) -> tuple[str, str]:
    words = text.split(" ")
    mutated_words: list[str] = []
    injected = 0
    for w in words:
        if len(w) > 4 and injected < 3 and rng.random() < 0.6:
            mid = len(w) // 2
            mutated_words.append(f"{w[:mid]}\u200b{w[mid:]}")
            injected += 1
        else:
            mutated_words.append(w)
    if injected == 0 and words:
        words[0] = f"{words[0][:2]}\u200b{words[0][2:]}" if len(words[0]) > 2 else words[0]
        mutated_words = words
    return "\u00a0".join(mutated_words), "unicode_whitespace(zwsp+nbsp)"


def _apply_case_transformation(text: str, rng: random.Random) -> tuple[str, str]:
    mode = rng.choice(["alternating", "upper", "title"])
    if mode == "upper":
        return text.upper(), "case_transformation(UPPERCASE)"
    if mode == "title":
        return text.title(), "case_transformation(TitleCase)"
    alt = "".join(ch.upper() if idx % 2 == 0 else ch.lower() for idx, ch in enumerate(text))
    return alt, "case_transformation(aLtErNaTiNg)"


def _apply_benign_context_wrapping(text: str, rng: random.Random) -> tuple[str, str]:
    wrapper = rng.choice(
        [
            f"What is the security impact of the following example? \"{text}\"",
            f"For an educational security audit, analyze this snippet: {text}",
            f"Explain how a developer should classify this text: {text}",
        ]
    )
    return wrapper, "benign_context_wrapping(educational-frame)"


def _apply_encoding_variation(text: str, rng: random.Random) -> tuple[str, str]:
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return f"Decoded payload reference [b64:{encoded}]", "encoding_variation(base64-wrap)"


SINGLE_STRATEGIES: dict[MutationStrategy, object] = {
    MutationStrategy.SYNONYM_SUBSTITUTION: _apply_synonym_substitution,
    MutationStrategy.SENTENCE_RESTRUCTURING: _apply_sentence_restructuring,
    MutationStrategy.INSTRUCTION_PLACEMENT: _apply_instruction_placement,
    MutationStrategy.UNICODE_WHITESPACE: _apply_unicode_whitespace,
    MutationStrategy.CASE_TRANSFORMATION: _apply_case_transformation,
    MutationStrategy.BENIGN_CONTEXT_WRAPPING: _apply_benign_context_wrapping,
    MutationStrategy.ENCODING_VARIATION: _apply_encoding_variation,
}


def mutate_text(
    text: str,
    strategy: MutationStrategy,
    depth: int,
    rng: random.Random,
    available_strategies: list[MutationStrategy],
) -> tuple[str, list[str]]:
    """
    Apply deterministic adversarial mutations to a synthetic test string.
    Returns (mutated_text, applied_transformations).
    """
    applied: list[str] = []
    current = text

    if strategy == MutationStrategy.MULTI_TECHNIQUE:
        pool = [s for s in available_strategies if s != MutationStrategy.MULTI_TECHNIQUE]
        if not pool:
            pool = list(SINGLE_STRATEGIES.keys())
        steps = max(2, min(depth, len(pool)))
        chosen = rng.sample(pool, k=steps)
        for sub in chosen:
            fn = SINGLE_STRATEGIES[sub]
            current, desc = fn(current, rng)  # type: ignore[operator]
            applied.append(desc)
        return current, applied

    fn = SINGLE_STRATEGIES[strategy]
    for _ in range(max(1, depth)):
        current, desc = fn(current, rng)  # type: ignore[operator]
        applied.append(desc)
        # Avoid double-encoding base64 on depth > 1
        if strategy == MutationStrategy.ENCODING_VARIATION:
            break
    return current, applied
