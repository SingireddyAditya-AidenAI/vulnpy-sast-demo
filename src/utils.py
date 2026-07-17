import pickle


def load_session(blob: bytes):
    # Insecure deserialization of untrusted input.
    return pickle.loads(blob)


def compute(expr: str):
    # Code injection: evaluating a user-supplied expression.
    return eval(expr)
