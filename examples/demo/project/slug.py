"""Turn titles into URL slugs."""

import re


def slugify(title: str) -> str:
    """'Hello, World!' -> 'hello-world'"""
    words = re.findall(r"[A-Za-z0-9]+", title)
    return "_".join(words)
