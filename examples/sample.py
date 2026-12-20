def clamp_nonnegative(value):
    if value < 0:
        return 0
    return value


def count_down(value):
    while value > 0:
        value = value - 1
    return value
