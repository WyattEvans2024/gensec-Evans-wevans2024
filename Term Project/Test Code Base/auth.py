"""Small authentication helper for the sample app."""

ALLOWED_USERS = ("wyatt", "admin", "guest")


def login(username, config):
    """Return the username when it's an allowed user, else None."""
    if username in ALLOWED_USERS:
        return username
    return None