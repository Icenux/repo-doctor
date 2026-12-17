"""Převod registru zkratek (`repo_doctor.keymap`) na Textual Binding objekty."""

from __future__ import annotations

from textual.binding import Binding

from repo_doctor.keymap import ACTIONS, LEGACY_KEYS, display_key, textual_keys


def bindings(*contexts: str, priority: bool = False) -> list[Binding]:
    # staré klávesy (#219) napřed: kdyby se se skutečnou klávesou potkaly, vyhraje skutečná
    out = [
        Binding(old, f"legacy_key('{action_id}', '{old}')", show=False)
        for ctx, old, action_id in LEGACY_KEYS
        if ctx in contexts
    ]
    for a in ACTIONS:
        if set(a.contexts) & set(contexts):
            out.append(
                Binding(
                    textual_keys(a.key),
                    a.action,
                    a.description,
                    show=a.show,
                    key_display=a.label
                    or (display_key(a.key) if "," in textual_keys(a.key) else None),
                    id=a.id,
                    priority=priority,
                )
            )
    return out
