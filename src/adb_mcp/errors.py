"""Error types shared across the package."""


class AdbError(Exception):
    """An anticipated failure. Its message is shown to the agent verbatim, so make it actionable."""
