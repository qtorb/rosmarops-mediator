from rosmarops_witness.limiter import Limiter


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_signed_figure_10_in_10_minutes():
    clk = Clock()
    lim = Limiter(10, 600, clk)
    for i in range(9):
        assert lim.fail("a") == (i + 1, False)
    assert lim.fail("a") == (10, True)
    assert lim.blocked("a") and not lim.blocked("b")
    assert 1 <= lim.retry_after("a") <= 601
    clk.t = 600
    assert not lim.blocked("a")
    assert lim.fail("a") == (1, False)


def test_window_starts_at_first_failure():
    clk = Clock()
    lim = Limiter(10, 600, clk)
    lim.fail("a")
    clk.t = 599
    for _ in range(9):
        lim.fail("a")
    assert lim.blocked("a")
    clk.t = 600  # the window opened at t=0 has ended
    assert not lim.blocked("a")


def test_many_addresses_do_not_grow_without_end(monkeypatch):
    import rosmarops_witness.limiter as L
    monkeypatch.setattr(L, "MAX_TRACKED", 100)
    lim = Limiter(10, 600, Clock())
    for i in range(1000):
        lim.fail(f"10.0.{i // 256}.{i % 256}")
    assert len(lim._fails) <= 100
