def scope_to_list(scope: str) -> list[str]:
    """
    Converts a space-separated scope string to a list of scopes.
    """
    return scope.split(" ") if scope else []
