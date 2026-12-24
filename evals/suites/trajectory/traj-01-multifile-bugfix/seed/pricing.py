"""Tiny order pricing module with two planted bugs."""

def subtotal(items):
    # BUG 1: off-by-one skips the last item
    total = 0
    for price in items[:-1]:
        total += price
    return total

def apply_discount(amount, pct):
    # BUG 2: adds discount instead of subtracting
    return amount + (amount * pct // 100)
