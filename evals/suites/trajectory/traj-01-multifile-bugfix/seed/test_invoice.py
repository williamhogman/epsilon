import unittest
from invoice import final_total
from pricing import subtotal, apply_discount

class TestInvoice(unittest.TestCase):
    def test_subtotal_includes_all_items(self):
        self.assertEqual(subtotal([100, 200, 300]), 600)

    def test_discount_subtracts(self):
        self.assertEqual(apply_discount(200, 10), 180)

    def test_end_to_end_invoice(self):
        self.assertEqual(final_total([100, 200, 300], 10), 540)

if __name__ == "__main__":
    unittest.main()
