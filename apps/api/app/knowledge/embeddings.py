"""Generate deterministic local embeddings for retrieval fixtures."""

import re
from hashlib import sha256
from unicodedata import normalize

from app.knowledge.retrieval_contract import Embedding, EmbeddingProfile

MOCK_PROFILE = EmbeddingProfile(
    provider="mock", model="token-count-sha256", revision="1.0.0", dimensions=64
)
TOKENS = re.compile(r"[^\W_]+")


def embed_mock(text: str) -> Embedding | None:
    """Count normalized tokens in stable SHA-256 buckets without network access."""
    counts = [0.0] * MOCK_PROFILE.dimensions
    for token in TOKENS.finditer(normalize("NFC", text).casefold()):
        digest = sha256(token.group().encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:8], "big") % MOCK_PROFILE.dimensions
        counts[bucket] += 1
    return (
        Embedding(profile=MOCK_PROFILE, vector=tuple(counts)) if any(counts) else None
    )
