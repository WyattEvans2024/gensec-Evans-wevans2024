"""Helper functions for the sample app."""


def load_config():
    """Return the app's default configuration."""
    return {"app_name": "SampleApp", "version": "1.0.0"}


def greet(username):
    """Return a greeting for the given user."""
    return f"Welcome, {username}!"
