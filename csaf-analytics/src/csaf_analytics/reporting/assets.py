"""Load packaged assets and expand explicit include/value tokens once."""
from importlib.resources import files
import re

_INCLUDE = re.compile(r"@@asset:([a-zA-Z0-9_./-]+)@@")
_VALUE = re.compile(r"@@value:([a-zA-Z0-9_]+)@@")


def asset_text(name: str, _parents: tuple[str, ...] = ()) -> str:
    if name.startswith("/") or ".." in name.split("/") or name in _parents:
        raise ValueError(f"Invalid or recursive report asset: {name}")
    text = files(__package__).joinpath(name).read_text(encoding="utf-8")
    return _INCLUDE.sub(lambda match: asset_text(match[1], (*_parents, name)), text)


def render_template(name: str, values: dict[str, str]) -> str:
    # Values are escaped by their caller according to HTML/JSON context.
    # One pass prevents data containing a token from being interpreted again.
    return _VALUE.sub(lambda match: values[match[1]], asset_text(f"templates/{name}"))
