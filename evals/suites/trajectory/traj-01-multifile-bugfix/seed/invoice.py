from pricing import subtotal, apply_discount

def final_total(items, discount_pct):
    sub = subtotal(items)
    return apply_discount(sub, discount_pct)
