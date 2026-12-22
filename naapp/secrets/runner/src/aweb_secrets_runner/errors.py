class Refused(Exception):
    """A fixed, value-free refusal suitable for the command's stderr."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class RefusedBeforeStart(Refused):
    """An accepted assignment was refused and no process was created for it.

    Only this is reported to the service as a refusal. A failure once a process
    may exist is never reported as one: its outcome is uncertain.
    """
