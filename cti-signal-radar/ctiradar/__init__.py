"""
cti-signal-radar: multilingual cyber/advisory signal monitor (stdlib-only).

Collects public RSS/Atom feeds (CERTs, vendor advisories, EU security pages),
deduplicates, classifies topics/kind, and emits evidence-tagged CSV + a delta brief.
Nothing is sent automatically. Use only public sources; respect source ToS.
"""

__version__ = "0.1.0"
