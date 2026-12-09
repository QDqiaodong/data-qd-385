from gettext import GNUTranslations
from io import BytesIO

from catalog import Catalog, InvalidCatalog
from sample import fixture


def main():
    for order in ("<", ">"):
        sample = fixture(order)
        catalog = Catalog(BytesIO(sample))
        assert catalog.validate() == 4
        translation = catalog.lookup(b"Archive", b"menu").decode()
        assert translation == GNUTranslations(BytesIO(sample)).pgettext("menu", "Archive")
        assert catalog.lookup(b"paused") == b""
        assert catalog.lookup(b"missing") is None
        print(f"{order} menu/Archive = {translation}; empty and missing distinguished")
    try:
        Catalog(BytesIO(sample[:-1])).validate()
    except InvalidCatalog as error:
        print(f"truncated catalog rejected: {error}")
    else:
        raise AssertionError("truncated catalog accepted")


if __name__ == "__main__":
    main()
