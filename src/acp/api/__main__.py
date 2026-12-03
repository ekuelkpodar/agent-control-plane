"""``python -m acp.api``: serve the API, with TLS when configured."""

from acp.api.app import main

if __name__ == "__main__":
    main()
