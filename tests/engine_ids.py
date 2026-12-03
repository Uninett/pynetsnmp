"""Engine IDs for the tests to use"""


def text_engine_id(text: bytes) -> str:
    """Returns an engine ID in the RFC 3411 text format, as hex. Like most real
    engine IDs, it has NUL bytes early on.
    """
    return "8000000004" + text.hex()
