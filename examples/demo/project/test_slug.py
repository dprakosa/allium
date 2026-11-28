import pytest
from slug import slugify


@pytest.mark.parametrize("title,slug", [
    ("Hello, World!", "hello-world"),
    ("  Bounded   autonomy ", "bounded-autonomy"),
    ("Release 2.0", "release-2-0"),
])
def test_slugify(title, slug):
    assert slugify(title) == slug
