"""Entry point for the sample app watched by the integrity monitor."""
from auth import login
from utils import load_config, greet


def run():
    """Load config, log in a demo user, and print a greeting."""
    config = load_config()
    user = login("wyatt", config)
    print(greet(user) if user else "Login failed")


if __name__ == "__main__":
    run()