# Replaces py_ecc 8.0.0's typing.py (type aliases only, used in annotations). Basilisk's canister runtime ships a
# minimal `typing` whose TypeVars cannot parameterise generics, so every alias here is a subscriptable no-op.
class _Alias:
    def __getitem__(self, item):
        return self

    def __call__(self, *args, **kwargs):
        return self


_ALIAS = _Alias()


def __getattr__(name):
    return _ALIAS
