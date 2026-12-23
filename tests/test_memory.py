from mcp_oauth_starter.memory import ExpiringMap, RateLimiter


def test_values_can_be_taken_once() -> None:
    values = ExpiringMap[str](seconds=60, max_items=10)
    key = values.add("value")

    assert values.get(key) == "value"
    assert values.pop(key) == "value"
    assert values.pop(key) is None


def test_values_expire() -> None:
    values = ExpiringMap[str](seconds=0, max_items=10)

    assert values.get(values.add("value")) is None


def test_full_map_drops_the_oldest_value() -> None:
    values = ExpiringMap[int](seconds=60, max_items=2)
    keys = [values.add(number) for number in range(3)]

    assert [values.get(key) for key in keys] == [None, 1, 2]


def test_rate_limit_is_per_key() -> None:
    limiter = RateLimiter(max_attempts=2, seconds=60)

    assert [limiter.allow("a") for _ in range(3)] == [True, True, False]
    assert limiter.allow("b")


def test_rate_limit_starts_over_after_the_window() -> None:
    limiter = RateLimiter(max_attempts=1, seconds=0)

    assert [limiter.allow("a") for _ in range(3)] == [True, True, True]
